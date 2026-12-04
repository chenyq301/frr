// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra dataplane ACL / QoS (Centec-style subset).
 *
 * This first implementation focuses on the Linux tc backend:
 *  - IPv4/MAC ACL permit/deny through clsact + flower;
 *  - class-map/policy-map/service-policy binding;
 *  - ingress/egress port policer and egress port shaper;
 *  - port trust / set-cos priority.
 *
 * It intentionally does not yet implement the full Centec profile/queue model;
 * the runtime structures and YANG are kept compatible for later expansion.
 */

#include <zebra.h>

#include <ctype.h>
#include <sys/wait.h>
#include <unistd.h>

#include "hook.h"
#include "if.h"
#include "log.h"
#include "northbound.h"
#include "vrf.h"
#include "yang.h"

#include "zebra/debug.h"
#include "zebra/interface.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_switch_policy.h"

struct zebra_policy_acl zebra_policy_acls[ZEBRA_POLICY_MAX_ACL];
struct zebra_policy_class zebra_policy_classes[ZEBRA_POLICY_MAX_CLASS];
struct zebra_policy_map zebra_policy_maps[ZEBRA_POLICY_MAX_PMAP];
struct zebra_policy_policer zebra_policy_policers[ZEBRA_POLICY_MAX_PROFILE];
struct zebra_policy_shape zebra_policy_shapes[ZEBRA_POLICY_MAX_PROFILE];
struct zebra_policy_if zebra_policy_ifs[ZEBRA_POLICY_MAX_IF];
bool zebra_policy_qos_enabled = true;

static const char *policy_tc(void)
{
	static const char *tc;

	if (!tc) {
		if (access("/usr/sbin/tc", X_OK) == 0)
			tc = "/usr/sbin/tc";
		else if (access("/sbin/tc", X_OK) == 0)
			tc = "/sbin/tc";
		else
			tc = "tc";
	}
	return tc;
}

static bool policy_ifname_ok(const char *name)
{
	size_t len;

	if (!name || !name[0])
		return false;
	len = strlen(name);
	if (len >= IFNAMSIZ)
		return false;
	for (size_t i = 0; i < len; i++)
		if (!(isalnum((unsigned char)name[i]) || name[i] == '_' ||
		      name[i] == '-' || name[i] == '.'))
			return false;
	return true;
}

static int policy_run(const char *fmt, ...)
{
	char cmd[1024];
	va_list ap;
	int ret;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof(cmd), fmt, ap);
	va_end(ap);

	if (IS_ZEBRA_DEBUG_SWITCHPORT)
		zlog_debug("POLICY-HAL: %s", cmd);

	ret = system(cmd);
	if (ret == -1)
		return -errno;
	if (!WIFEXITED(ret))
		return -EIO;
	return WEXITSTATUS(ret);
}

struct zebra_policy_if *zebra_policy_if_get(const char *ifname, bool create)
{
	struct zebra_policy_if *free_slot = NULL;

	if (!ifname || !ifname[0])
		return NULL;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *p = &zebra_policy_ifs[i];

		if (p->used && !strcmp(p->ifname, ifname))
			return p;
		if (!p->used && !free_slot)
			free_slot = p;
	}

	if (!create || !free_slot)
		return NULL;

	free_slot->used = true;
	snprintf(free_slot->ifname, sizeof(free_slot->ifname), "%s", ifname);
	return free_slot;
}

struct zebra_policy_acl *zebra_policy_acl_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACL; i++)
		if (zebra_policy_acls[i].used &&
		    !strcmp(zebra_policy_acls[i].name, name))
			return &zebra_policy_acls[i];
	return NULL;
}

static struct zebra_policy_acl *policy_acl_get(const char *name,
					       enum zebra_policy_acl_type type)
{
	struct zebra_policy_acl *acl = zebra_policy_acl_lookup(name);

	if (acl)
		return acl;

	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACL; i++) {
		acl = &zebra_policy_acls[i];
		if (acl->used)
			continue;
		acl->used = true;
		acl->type = type;
		snprintf(acl->name, sizeof(acl->name), "%s", name);
		return acl;
	}
	return NULL;
}

struct zebra_policy_class *zebra_policy_class_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_CLASS; i++)
		if (zebra_policy_classes[i].used &&
		    !strcmp(zebra_policy_classes[i].name, name))
			return &zebra_policy_classes[i];
	return NULL;
}

struct zebra_policy_map *zebra_policy_map_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++)
		if (zebra_policy_maps[i].used &&
		    !strcmp(zebra_policy_maps[i].name, name))
			return &zebra_policy_maps[i];
	return NULL;
}

struct zebra_policy_policer *zebra_policy_policer_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++)
		if (zebra_policy_policers[i].used &&
		    !strcmp(zebra_policy_policers[i].name, name))
			return &zebra_policy_policers[i];
	return NULL;
}

struct zebra_policy_shape *zebra_policy_shape_lookup(const char *name)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++)
		if (zebra_policy_shapes[i].used &&
		    !strcmp(zebra_policy_shapes[i].name, name))
			return &zebra_policy_shapes[i];
	return NULL;
}

static struct zebra_policy_ace *policy_ace_lookup(struct zebra_policy_acl *acl,
						  uint16_t seq)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++)
		if (acl->ace[i].used && acl->ace[i].seq == seq)
			return &acl->ace[i];
	return NULL;
}

static int policy_ace_cmp(const void *a, const void *b)
{
	const struct zebra_policy_ace *aa = a;
	const struct zebra_policy_ace *bb = b;

	return (int)aa->seq - (int)bb->seq;
}

static void policy_acl_sort(struct zebra_policy_acl *acl)
{
	qsort(acl->ace, ZEBRA_POLICY_MAX_ACE, sizeof(acl->ace[0]),
	      policy_ace_cmp);
}

/* -------------------------------------------------------------------------
 * tc backend
 * ------------------------------------------------------------------------- */

static void policy_chain_clear(const char *ifname, bool ingress, int chain)
{
	if (!policy_ifname_ok(ifname))
		return;

	(void)policy_run("%s filter del dev %s %s chain %d >/dev/null 2>&1",
			 policy_tc(), ifname, ingress ? "ingress" : "egress",
			 chain);
}

static void policy_pref_clear(const char *ifname, bool ingress, uint16_t pref)
{
	if (!policy_ifname_ok(ifname))
		return;

	(void)policy_run("%s filter del dev %s %s pref %u >/dev/null 2>&1",
			 policy_tc(), ifname, ingress ? "ingress" : "egress",
			 pref);
}

static int policy_clsact(const char *ifname)
{
	if (!policy_ifname_ok(ifname))
		return -EINVAL;

	(void)policy_run("%s qdisc add dev %s clsact >/dev/null 2>&1",
			 policy_tc(), ifname);
	return 0;
}

static void policy_acl_build_flower(const struct zebra_policy_ace *ace,
				    enum zebra_policy_acl_type type, char *buf,
				    size_t len)
{
	size_t used = 0;

	if (type == ZEBRA_POLICY_ACL_IP) {
		if (ace->src[0] && strcmp(ace->src, "any"))
			used += snprintf(buf + used, len - used, " src_ip %s",
					 ace->src);
		if (ace->dst[0] && strcmp(ace->dst, "any"))
			used += snprintf(buf + used, len - used, " dst_ip %s",
					 ace->dst);
		if (ace->protocol[0] && strcmp(ace->protocol, "ip")) {
			used += snprintf(buf + used, len - used, " ip_proto %s",
					 ace->protocol);
			if (!strcmp(ace->protocol, "tcp") ||
			    !strcmp(ace->protocol, "udp")) {
				if (ace->src_port)
					used += snprintf(buf + used, len - used,
							 " src_port %u",
							 ace->src_port);
				if (ace->dst_port)
					used += snprintf(buf + used, len - used,
							 " dst_port %u",
							 ace->dst_port);
			}
		}
	} else {
		if (ace->src_mac[0])
			used += snprintf(buf + used, len - used, " src_mac %s",
					 ace->src_mac);
		if (ace->dst_mac[0])
			used += snprintf(buf + used, len - used, " dst_mac %s",
					 ace->dst_mac);
		if (ace->vlan)
			used += snprintf(buf + used, len - used, " vlan_id %u",
					 ace->vlan);
		if (ace->ether_type)
			used += snprintf(buf + used, len - used,
					 " ether_type 0x%04x", ace->ether_type);
	}
}

static bool policy_qos_ingress_present(const struct zebra_policy_if *cfg)
{
	return cfg && zebra_policy_qos_enabled &&
	       ((cfg->policer_in[0]) ||
		(cfg->trust[0] && !strcmp(cfg->trust, "port")) ||
		cfg->set_cos);
}

static int policy_acl_apply_if(struct interface *ifp,
			       struct zebra_policy_if *cfg, bool ingress)
{
	const char *policy_name = ingress ? cfg->policy_in : cfg->policy_out;
	struct zebra_policy_map *pm;
	struct zebra_policy_class *cm;
	struct zebra_policy_acl *acl;
	uint16_t pref = ZEBRA_POLICY_ACL_PREF_BASE;

	if (!ifp || !policy_ifname_ok(ifp->name))
		return -EINVAL;

	(void)policy_clsact(ifp->name);
	policy_chain_clear(ifp->name, ingress, 20);
	policy_pref_clear(ifp->name, ingress, 1);

	if (!policy_name[0])
		return 0;

	pm = zebra_policy_map_lookup(policy_name);
	if (!pm)
		return -ENOENT;
	cm = zebra_policy_class_lookup(pm->class_map);
	if (!cm)
		return -ENOENT;
	acl = zebra_policy_acl_lookup(cm->access_list);
	if (!acl)
		return -ENOENT;

	/* Jump from chain 0 into the ACL chain.  The ACL chain sits before QoS
	 * so a police action cannot bypass the ACL decision. */
	(void)policy_run(
		"%s filter add dev %s %s chain 0 protocol all pref 1 matchall action goto chain 20",
		policy_tc(), ifp->name, ingress ? "ingress" : "egress");

	policy_acl_sort(acl);
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++) {
		const struct zebra_policy_ace *ace = &acl->ace[i];
		char match[512] = "";
		const char *action;

		if (!ace->used)
			continue;

		policy_acl_build_flower(ace, acl->type, match,
					sizeof(match));
		action = ace->action == ZEBRA_POLICY_ACTION_PERMIT
				 ? ((ingress && policy_qos_ingress_present(cfg))
					    ? "goto chain 30"
					    : "ok")
				 : "drop";
		if (match[0])
			(void)policy_run(
				"%s filter add dev %s %s chain 20 protocol %s pref %u flower%s action %s",
				policy_tc(), ifp->name,
				ingress ? "ingress" : "egress",
				acl->type == ZEBRA_POLICY_ACL_IP ? "ip" : "all",
				pref, match, action);
		else
			(void)policy_run(
				"%s filter add dev %s %s chain 20 protocol all pref %u matchall action %s",
				policy_tc(), ifp->name,
				ingress ? "ingress" : "egress", pref, action);
		pref++;
	}

	/* Implicit deny at the end of the policy. */
	(void)policy_run(
		"%s filter add dev %s %s chain 20 protocol %s pref %u matchall action drop",
		policy_tc(), ifp->name, ingress ? "ingress" : "egress",
		acl->type == ZEBRA_POLICY_ACL_IP ? "ip" : "all",
		ZEBRA_POLICY_ACL_DEFAULT_PREF);

	return 0;
}

static int policy_qos_apply_if(struct interface *ifp,
			       struct zebra_policy_if *cfg)
{
	struct zebra_policy_shape *shape;
	struct zebra_policy_policer *pol;
	char actions[512] = "";
	size_t used = 0;

	if (!ifp || !policy_ifname_ok(ifp->name))
		return -EINVAL;

	policy_pref_clear(ifp->name, true, ZEBRA_POLICY_QOS_POLICER_PREF);
	policy_pref_clear(ifp->name, false, ZEBRA_POLICY_QOS_POLICER_PREF);
	policy_pref_clear(ifp->name, true, ZEBRA_POLICY_QOS_TRUST_PREF);
	policy_chain_clear(ifp->name, true, 30);

	if (!zebra_policy_qos_enabled)
		return 0;

	if (cfg->shape[0]) {
		shape = zebra_policy_shape_lookup(cfg->shape);
		if (shape && shape->pir)
			(void)policy_run(
				"%s qdisc replace dev %s root handle 1: tbf rate %ukbit burst 32k latency 50ms",
				policy_tc(), ifp->name, shape->pir);
	}

	if (cfg->policer_in[0]) {
		pol = zebra_policy_policer_lookup(cfg->policer_in);
		if (pol && pol->cir)
			used += snprintf(actions + used,
					 sizeof(actions) - used,
					 " action police rate %ukbit burst %u drop",
					 pol->cir, pol->cbs ? pol->cbs : 32000);
	}

	if ((cfg->trust[0] && !strcmp(cfg->trust, "port")) ||
	    cfg->set_cos)
		used += snprintf(actions + used, sizeof(actions) - used,
				 " action skbedit priority %u", cfg->set_cos);

	if (used || policy_qos_ingress_present(cfg)) {
		(void)policy_clsact(ifp->name);
		if (used)
			snprintf(actions + used, sizeof(actions) - used,
				 " action ok");
		else
			snprintf(actions, sizeof(actions), "action ok");
		if (!cfg->policy_in[0])
			(void)policy_run(
				"%s filter add dev %s ingress chain 0 protocol all pref 1 matchall action goto chain 30",
				policy_tc(), ifp->name);
		(void)policy_run(
			"%s filter add dev %s ingress chain 30 pref %u matchall %s",
			policy_tc(), ifp->name,
			ZEBRA_POLICY_QOS_POLICER_PREF, actions);
	}

	return 0;
}

void zebra_policy_sync_all(void)
{
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_IF; i++) {
		struct zebra_policy_if *cfg = &zebra_policy_ifs[i];
		struct interface *ifp;

		if (!cfg->used || !cfg->ifname[0])
			continue;

		ifp = zebra_switch_interface_lookup(cfg->ifname);
		if (!ifp)
			continue;

		(void)policy_acl_apply_if(ifp, cfg, true);
		(void)policy_acl_apply_if(ifp, cfg, false);
		(void)policy_qos_apply_if(ifp, cfg);
	}
}

/* -------------------------------------------------------------------------
 * Interface hooks
 * ------------------------------------------------------------------------- */

static int policy_if_event(struct interface *ifp)
{
	(void)ifp;
	zebra_policy_sync_all();
	return 0;
}

void zebra_policy_init(void)
{
	memset(zebra_policy_acls, 0, sizeof(zebra_policy_acls));
	memset(zebra_policy_classes, 0, sizeof(zebra_policy_classes));
	memset(zebra_policy_maps, 0, sizeof(zebra_policy_maps));
	memset(zebra_policy_policers, 0, sizeof(zebra_policy_policers));
	memset(zebra_policy_shapes, 0, sizeof(zebra_policy_shapes));
	memset(zebra_policy_ifs, 0, sizeof(zebra_policy_ifs));
	zebra_policy_qos_enabled = true;

	hook_register_prio(if_add, 20, policy_if_event);
	hook_register_prio(if_up, 20, policy_if_event);
	hook_register_prio(if_down, 20, policy_if_event);
}

void zebra_policy_fini(void)
{
	/* Configuration is replayed on restart; kernel state is removed with
	 * the netdev/container.  Best effort cleanup is intentionally omitted. */
}

/* -------------------------------------------------------------------------
 * Northbound helpers
 * ------------------------------------------------------------------------- */

static const char *policy_parent_name(const struct lyd_node *dnode,
				      const char *parent)
{
	const struct lyd_node *p = yang_dnode_get_parent(dnode, parent);

	return p ? yang_dnode_get_string(p, "name") : NULL;
}

static const char *policy_ifname_from_dnode(const struct lyd_node *dnode)
{
	const struct lyd_node *p = yang_dnode_get_parent(dnode, "interface");

	return p ? yang_dnode_get_string(p, "name") : NULL;
}

static int policy_nb_err(char *errmsg, size_t len, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(errmsg, len, fmt, ap);
	va_end(ap);
	return NB_ERR_VALIDATION;
}

int zebra_policy_acl_ip_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (!name || !name[0] || strlen(name) >= sizeof(acl->name))
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid ACL name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = policy_acl_get(name, ZEBRA_POLICY_ACL_IP);
	if (!acl)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL table full");
	return NB_OK;
}

int zebra_policy_acl_ip_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(name);
	if (acl && acl->type == ZEBRA_POLICY_ACL_IP)
		memset(acl, 0, sizeof(*acl));
	return NB_OK;
}

static int policy_acl_entry_create(struct nb_cb_create_args *args,
				   enum zebra_policy_acl_type type)
{
	const char *acl_name;
	struct zebra_policy_acl *acl;
	struct zebra_policy_ace *ace;
	uint16_t seq;
	uint8_t action;

	acl_name = policy_parent_name(args->dnode,
				      type == ZEBRA_POLICY_ACL_IP ? "ip" : "mac");
	if (!acl_name)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL parent missing");
	seq = yang_dnode_get_uint16(args->dnode, "seq");
	action = yang_dnode_exists(args->dnode, "action")
			 ? yang_dnode_get_enum(args->dnode, "action")
			 : ZEBRA_POLICY_ACTION_DENY;
	if (seq == 0 || action > ZEBRA_POLICY_ACTION_DENY)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid ACL entry");

	if (args->event != NB_EV_APPLY)
		return NB_OK;

	acl = policy_acl_get(acl_name, type);
	if (!acl)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL table full");
	ace = policy_ace_lookup(acl, seq);
	if (!ace) {
		for (size_t i = 0; i < ZEBRA_POLICY_MAX_ACE; i++)
			if (!acl->ace[i].used) {
				ace = &acl->ace[i];
				break;
			}
	}
	if (!ace)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL entry table full");

	memset(ace, 0, sizeof(*ace));
	ace->used = true;
	ace->seq = seq;
	ace->action = action;

	if (type == ZEBRA_POLICY_ACL_IP) {
		const char *v;

		if (yang_dnode_exists(args->dnode, "src-ip")) {
			v = yang_dnode_get_string(args->dnode, "src-ip");
			snprintf(ace->src, sizeof(ace->src), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "dst-ip")) {
			v = yang_dnode_get_string(args->dnode, "dst-ip");
			snprintf(ace->dst, sizeof(ace->dst), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "protocol")) {
			v = yang_dnode_get_string(args->dnode, "protocol");
			snprintf(ace->protocol, sizeof(ace->protocol), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "src-port"))
			ace->src_port = yang_dnode_get_uint16(args->dnode,
							     "src-port");
		if (yang_dnode_exists(args->dnode, "dst-port"))
			ace->dst_port = yang_dnode_get_uint16(args->dnode,
							     "dst-port");
	} else {
		const char *v;

		if (yang_dnode_exists(args->dnode, "src-mac")) {
			v = yang_dnode_get_string(args->dnode, "src-mac");
			snprintf(ace->src_mac, sizeof(ace->src_mac), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "dst-mac")) {
			v = yang_dnode_get_string(args->dnode, "dst-mac");
			snprintf(ace->dst_mac, sizeof(ace->dst_mac), "%s", v);
		}
		if (yang_dnode_exists(args->dnode, "vlan"))
			ace->vlan = yang_dnode_get_uint16(args->dnode, "vlan");
		if (yang_dnode_exists(args->dnode, "ether-type"))
			ace->ether_type = yang_dnode_get_uint16(args->dnode,
							       "ether-type");
	}

	return NB_OK;
}

int zebra_policy_acl_ip_entry_create(struct nb_cb_create_args *args)
{
	return policy_acl_entry_create(args, ZEBRA_POLICY_ACL_IP);
}

int zebra_policy_acl_ip_entry_destroy(struct nb_cb_destroy_args *args)
{
	const char *acl_name = policy_parent_name(args->dnode, "ip");
	uint16_t seq = yang_dnode_get_uint16(args->dnode, "seq");
	struct zebra_policy_acl *acl;
	struct zebra_policy_ace *ace;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(acl_name);
	if (acl && (ace = policy_ace_lookup(acl, seq)))
		memset(ace, 0, sizeof(*ace));
	return NB_OK;
}

int zebra_policy_acl_mac_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (!name || !name[0] || strlen(name) >= sizeof(acl->name))
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid MAC ACL name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = policy_acl_get(name, ZEBRA_POLICY_ACL_MAC);
	if (!acl)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "ACL table full");
	return NB_OK;
}

int zebra_policy_acl_mac_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_acl *acl;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(name);
	if (acl && acl->type == ZEBRA_POLICY_ACL_MAC)
		memset(acl, 0, sizeof(*acl));
	return NB_OK;
}

int zebra_policy_acl_mac_entry_create(struct nb_cb_create_args *args)
{
	return policy_acl_entry_create(args, ZEBRA_POLICY_ACL_MAC);
}

int zebra_policy_acl_mac_entry_destroy(struct nb_cb_destroy_args *args)
{
	const char *acl_name = policy_parent_name(args->dnode, "mac");
	uint16_t seq = yang_dnode_get_uint16(args->dnode, "seq");
	struct zebra_policy_acl *acl;
	struct zebra_policy_ace *ace;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	acl = zebra_policy_acl_lookup(acl_name);
	if (acl && (ace = policy_ace_lookup(acl, seq)))
		memset(ace, 0, sizeof(*ace));
	return NB_OK;
}

int zebra_policy_class_map_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_class *cm = NULL;

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid class-map name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_CLASS; i++)
		if (!zebra_policy_classes[i].used ||
		    !strcmp(zebra_policy_classes[i].name, name)) {
			cm = &zebra_policy_classes[i];
			break;
		}
	if (!cm)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "class-map table full");
	cm->used = true;
	snprintf(cm->name, sizeof(cm->name), "%s", name);
	return NB_OK;
}

int zebra_policy_class_map_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_class *cm = zebra_policy_class_lookup(name);

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	if (cm)
		memset(cm, 0, sizeof(*cm));
	return NB_OK;
}

int zebra_policy_policy_map_create(struct nb_cb_create_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_map *pm = NULL;

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid policy-map name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	for (size_t i = 0; i < ZEBRA_POLICY_MAX_PMAP; i++)
		if (!zebra_policy_maps[i].used ||
		    !strcmp(zebra_policy_maps[i].name, name)) {
			pm = &zebra_policy_maps[i];
			break;
		}
	if (!pm)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "policy-map table full");
	pm->used = true;
	snprintf(pm->name, sizeof(pm->name), "%s", name);
	return NB_OK;
}

int zebra_policy_policy_map_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	if (pm)
		memset(pm, 0, sizeof(*pm));
	return NB_OK;
}

static int policy_service_set(struct nb_cb_modify_args *args, bool ingress)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	const char *pm = yang_dnode_get_string(args->dnode, NULL);
	struct zebra_policy_if *cfg;

	if (!ifname)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface missing");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, true);
	if (!cfg)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface table full");
	snprintf(ingress ? cfg->policy_in : cfg->policy_out,
		 ingress ? sizeof(cfg->policy_in) : sizeof(cfg->policy_out),
		 "%s", pm ? pm : "");
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_service_input_modify(struct nb_cb_modify_args *args)
{
	return policy_service_set(args, true);
}

int zebra_policy_service_output_modify(struct nb_cb_modify_args *args)
{
	return policy_service_set(args, false);
}

static int policy_service_destroy(struct nb_cb_destroy_args *args, bool ingress)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, false);
	if (cfg)
		(ingress ? cfg->policy_in : cfg->policy_out)[0] = '\0';
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_service_input_destroy(struct nb_cb_destroy_args *args)
{
	return policy_service_destroy(args, true);
}

int zebra_policy_service_output_destroy(struct nb_cb_destroy_args *args)
{
	return policy_service_destroy(args, false);
}

int zebra_policy_qos_enabled_modify(struct nb_cb_modify_args *args)
{
	if (args->event == NB_EV_APPLY) {
		zebra_policy_qos_enabled =
			yang_dnode_get_bool(args->dnode, NULL);
		zebra_policy_sync_all();
	}
	return NB_OK;
}

static int policy_profile_create(struct nb_cb_create_args *args, bool shape)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_policer *pol;
	struct zebra_policy_shape *sh;

	if (!name || !name[0])
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "invalid profile name");
	if (args->event != NB_EV_APPLY)
		return NB_OK;

	if (shape) {
		for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
			sh = &zebra_policy_shapes[i];
			if (!sh->used || !strcmp(sh->name, name)) {
				sh->used = true;
				snprintf(sh->name, sizeof(sh->name), "%s", name);
				if (yang_dnode_exists(args->dnode, "pir"))
					sh->pir = yang_dnode_get_uint32(
						args->dnode, "pir");
				return NB_OK;
			}
		}
	} else {
		for (size_t i = 0; i < ZEBRA_POLICY_MAX_PROFILE; i++) {
			pol = &zebra_policy_policers[i];
			if (!pol->used || !strcmp(pol->name, name)) {
				pol->used = true;
				snprintf(pol->name, sizeof(pol->name), "%s",
					 name);
				if (yang_dnode_exists(args->dnode, "cir"))
					pol->cir = yang_dnode_get_uint32(
						args->dnode, "cir");
				if (yang_dnode_exists(args->dnode, "cbs"))
					pol->cbs = yang_dnode_get_uint32(
						args->dnode, "cbs");
				if (yang_dnode_exists(args->dnode, "eir"))
					pol->eir = yang_dnode_get_uint32(
						args->dnode, "eir");
				if (yang_dnode_exists(args->dnode, "ebs"))
					pol->ebs = yang_dnode_get_uint32(
						args->dnode, "ebs");
				return NB_OK;
			}
		}
	}
	return policy_nb_err(args->errmsg, args->errmsg_len,
			     "profile table full");
}

int zebra_policy_policer_create(struct nb_cb_create_args *args)
{
	return policy_profile_create(args, false);
}

int zebra_policy_shape_create(struct nb_cb_create_args *args)
{
	return policy_profile_create(args, true);
}

int zebra_policy_policer_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_policer *p = zebra_policy_policer_lookup(name);

	if (args->event == NB_EV_APPLY && p)
		memset(p, 0, sizeof(*p));
	return NB_OK;
}

int zebra_policy_shape_destroy(struct nb_cb_destroy_args *args)
{
	const char *name = yang_dnode_get_string(args->dnode, "name");
	struct zebra_policy_shape *s = zebra_policy_shape_lookup(name);

	if (args->event == NB_EV_APPLY && s)
		memset(s, 0, sizeof(*s));
	return NB_OK;
}

static int policy_if_leaf_modify(struct nb_cb_modify_args *args,
				 const char *leaf)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg;

	if (!ifname)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface missing");
	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, true);
	if (!cfg)
		return policy_nb_err(args->errmsg, args->errmsg_len,
				     "interface table full");
	if (!strcmp(leaf, "trust"))
		snprintf(cfg->trust, sizeof(cfg->trust), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "set-cos"))
		cfg->set_cos = yang_dnode_get_uint8(args->dnode, NULL);
	else if (!strcmp(leaf, "port-shape-profile"))
		snprintf(cfg->shape, sizeof(cfg->shape), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "port-policer-input"))
		snprintf(cfg->policer_in, sizeof(cfg->policer_in), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	else if (!strcmp(leaf, "port-policer-output"))
		snprintf(cfg->policer_out, sizeof(cfg->policer_out), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_if_trust_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "trust");
}

int zebra_policy_if_set_cos_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "set-cos");
}

int zebra_policy_if_shape_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "port-shape-profile");
}

int zebra_policy_if_policer_in_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "port-policer-input");
}

int zebra_policy_if_policer_out_modify(struct nb_cb_modify_args *args)
{
	return policy_if_leaf_modify(args, "port-policer-output");
}

static int policy_if_leaf_destroy(struct nb_cb_destroy_args *args,
				  const char *leaf)
{
	const char *ifname = policy_ifname_from_dnode(args->dnode);
	struct zebra_policy_if *cfg;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	cfg = zebra_policy_if_get(ifname, false);
	if (!cfg)
		return NB_OK;
	if (!strcmp(leaf, "trust"))
		cfg->trust[0] = '\0';
	else if (!strcmp(leaf, "set-cos"))
		cfg->set_cos = 0;
	else if (!strcmp(leaf, "port-shape-profile"))
		cfg->shape[0] = '\0';
	else if (!strcmp(leaf, "port-policer-input"))
		cfg->policer_in[0] = '\0';
	else if (!strcmp(leaf, "port-policer-output"))
		cfg->policer_out[0] = '\0';
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_if_trust_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "trust");
}

int zebra_policy_if_set_cos_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "set-cos");
}

int zebra_policy_if_shape_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "port-shape-profile");
}

int zebra_policy_if_policer_in_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "port-policer-input");
}

int zebra_policy_if_policer_out_destroy(struct nb_cb_destroy_args *args)
{
	return policy_if_leaf_destroy(args, "port-policer-output");
}

static struct zebra_policy_ace *
policy_ace_from_leaf(const struct lyd_node *dnode,
		     struct zebra_policy_acl **acl_out)
{
	const struct lyd_node *entry, *acl_node;
	const char *acl_name;
	uint16_t seq;
	struct zebra_policy_acl *acl;

	entry = yang_dnode_get_parent(dnode, "entry");
	if (!entry)
		return NULL;
	acl_node = yang_dnode_get_parent(entry, "ip");
	if (!acl_node)
		acl_node = yang_dnode_get_parent(entry, "mac");
	if (!acl_node)
		return NULL;
	acl_name = yang_dnode_get_string(acl_node, "name");
	seq = yang_dnode_get_uint16(entry, "seq");
	acl = zebra_policy_acl_lookup(acl_name);
	if (!acl)
		return NULL;
	if (acl_out)
		*acl_out = acl;
	return policy_ace_lookup(acl, seq);
}

static int policy_acl_field_modify(struct nb_cb_modify_args *args,
				   enum zebra_policy_acl_type type)
{
	struct zebra_policy_acl *acl = NULL;
	struct zebra_policy_ace *ace;
	const char *leaf;
	const char *value;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	ace = policy_ace_from_leaf(args->dnode, &acl);
	if (!ace || acl->type != type)
		return NB_OK;
	leaf = args->dnode->schema->name;
	value = yang_dnode_get_string(args->dnode, NULL);

	if (type == ZEBRA_POLICY_ACL_IP) {
		if (!strcmp(leaf, "src-ip"))
			snprintf(ace->src, sizeof(ace->src), "%s", value);
		else if (!strcmp(leaf, "dst-ip"))
			snprintf(ace->dst, sizeof(ace->dst), "%s", value);
		else if (!strcmp(leaf, "protocol"))
			snprintf(ace->protocol, sizeof(ace->protocol), "%s",
				 value);
		else if (!strcmp(leaf, "src-port"))
			ace->src_port = yang_dnode_get_uint16(args->dnode,
							     NULL);
		else if (!strcmp(leaf, "dst-port"))
			ace->dst_port = yang_dnode_get_uint16(args->dnode,
							     NULL);
		else if (!strcmp(leaf, "action"))
			ace->action = yang_dnode_get_enum(args->dnode, NULL);
	} else {
		if (!strcmp(leaf, "src-mac"))
			snprintf(ace->src_mac, sizeof(ace->src_mac), "%s",
				 value);
		else if (!strcmp(leaf, "dst-mac"))
			snprintf(ace->dst_mac, sizeof(ace->dst_mac), "%s",
				 value);
		else if (!strcmp(leaf, "vlan"))
			ace->vlan = yang_dnode_get_uint16(args->dnode, NULL);
		else if (!strcmp(leaf, "ether-type"))
			ace->ether_type = yang_dnode_get_uint16(args->dnode,
							       NULL);
		else if (!strcmp(leaf, "action"))
			ace->action = yang_dnode_get_enum(args->dnode, NULL);
	}
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_acl_ip_entry_field_modify(struct nb_cb_modify_args *args)
{
	return policy_acl_field_modify(args, ZEBRA_POLICY_ACL_IP);
}

int zebra_policy_acl_mac_entry_field_modify(struct nb_cb_modify_args *args)
{
	return policy_acl_field_modify(args, ZEBRA_POLICY_ACL_MAC);
}

int zebra_policy_class_map_access_list_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "class-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_class *cm = zebra_policy_class_lookup(name);

	if (args->event == NB_EV_APPLY && cm) {
		snprintf(cm->access_list, sizeof(cm->access_list), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
		zebra_policy_sync_all();
	}
	return NB_OK;
}

int zebra_policy_policy_map_class_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		snprintf(pm->class_map, sizeof(pm->class_map), "%s",
			 yang_dnode_get_string(args->dnode, NULL));
		zebra_policy_sync_all();
	}
	return NB_OK;
}

int zebra_policy_policer_field_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policer-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_policer *pol = zebra_policy_policer_lookup(name);
	const char *leaf = args->dnode->schema->name;

	if (args->event != NB_EV_APPLY || !pol)
		return NB_OK;
	if (!strcmp(leaf, "cir"))
		pol->cir = yang_dnode_get_uint32(args->dnode, NULL);
	else if (!strcmp(leaf, "cbs"))
		pol->cbs = yang_dnode_get_uint32(args->dnode, NULL);
	else if (!strcmp(leaf, "eir"))
		pol->eir = yang_dnode_get_uint32(args->dnode, NULL);
	else if (!strcmp(leaf, "ebs"))
		pol->ebs = yang_dnode_get_uint32(args->dnode, NULL);
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_shape_pir_modify(struct nb_cb_modify_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(
		args->dnode, "port-shape-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_shape *sh = zebra_policy_shape_lookup(name);

	if (args->event == NB_EV_APPLY && sh) {
		sh->pir = yang_dnode_get_uint32(args->dnode, NULL);
		zebra_policy_sync_all();
	}
	return NB_OK;
}

int zebra_policy_qos_enabled_destroy(struct nb_cb_destroy_args *args)
{
	if (args->event == NB_EV_APPLY) {
		zebra_policy_qos_enabled = true;
		zebra_policy_sync_all();
	}
	return NB_OK;
}

static int policy_acl_field_destroy(struct nb_cb_destroy_args *args,
				    enum zebra_policy_acl_type type)
{
	struct zebra_policy_acl *acl = NULL;
	struct zebra_policy_ace *ace;
	const char *leaf;

	if (args->event != NB_EV_APPLY)
		return NB_OK;
	ace = policy_ace_from_leaf(args->dnode, &acl);
	if (!ace || acl->type != type)
		return NB_OK;
	leaf = args->dnode->schema->name;
	if (!strcmp(leaf, "action"))
		ace->action = ZEBRA_POLICY_ACTION_DENY;
	else if (type == ZEBRA_POLICY_ACL_IP) {
		if (!strcmp(leaf, "src-ip"))
			ace->src[0] = '\0';
		else if (!strcmp(leaf, "dst-ip"))
			ace->dst[0] = '\0';
		else if (!strcmp(leaf, "protocol"))
			ace->protocol[0] = '\0';
		else if (!strcmp(leaf, "src-port"))
			ace->src_port = 0;
		else if (!strcmp(leaf, "dst-port"))
			ace->dst_port = 0;
	} else {
		if (!strcmp(leaf, "src-mac"))
			ace->src_mac[0] = '\0';
		else if (!strcmp(leaf, "dst-mac"))
			ace->dst_mac[0] = '\0';
		else if (!strcmp(leaf, "vlan"))
			ace->vlan = 0;
		else if (!strcmp(leaf, "ether-type"))
			ace->ether_type = 0;
	}
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_acl_ip_entry_field_destroy(struct nb_cb_destroy_args *args)
{
	return policy_acl_field_destroy(args, ZEBRA_POLICY_ACL_IP);
}

int zebra_policy_acl_mac_entry_field_destroy(struct nb_cb_destroy_args *args)
{
	return policy_acl_field_destroy(args, ZEBRA_POLICY_ACL_MAC);
}

int zebra_policy_class_map_access_list_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "class-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_class *cm = zebra_policy_class_lookup(name);

	if (args->event == NB_EV_APPLY && cm) {
		cm->access_list[0] = '\0';
		zebra_policy_sync_all();
	}
	return NB_OK;
}

int zebra_policy_policy_map_class_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policy-map");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_map *pm = zebra_policy_map_lookup(name);

	if (args->event == NB_EV_APPLY && pm) {
		pm->class_map[0] = '\0';
		zebra_policy_sync_all();
	}
	return NB_OK;
}

int zebra_policy_policer_field_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(args->dnode,
							 "policer-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_policer *pol = zebra_policy_policer_lookup(name);
	const char *leaf = args->dnode->schema->name;

	if (args->event != NB_EV_APPLY || !pol)
		return NB_OK;
	if (!strcmp(leaf, "cir"))
		pol->cir = 0;
	else if (!strcmp(leaf, "cbs"))
		pol->cbs = 0;
	else if (!strcmp(leaf, "eir"))
		pol->eir = 0;
	else if (!strcmp(leaf, "ebs"))
		pol->ebs = 0;
	zebra_policy_sync_all();
	return NB_OK;
}

int zebra_policy_shape_pir_destroy(struct nb_cb_destroy_args *args)
{
	const struct lyd_node *p = yang_dnode_get_parent(
		args->dnode, "port-shape-profile");
	const char *name = p ? yang_dnode_get_string(p, "name") : NULL;
	struct zebra_policy_shape *sh = zebra_policy_shape_lookup(name);

	if (args->event == NB_EV_APPLY && sh) {
		sh->pir = 0;
		zebra_policy_sync_all();
	}
	return NB_OK;
}

void zebra_policy_apply_finish(struct nb_cb_apply_finish_args *args)
{
	(void)args;
	zebra_policy_sync_all();
}
