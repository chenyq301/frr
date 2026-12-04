// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Zebra port mirroring (local SPAN) CLI.
 */

#include <zebra.h>

#include "command.h"
#include "if.h"
#include "northbound.h"
#include "northbound_cli.h"
#include "vrf.h"
#include "vty.h"
#include "yang.h"

#include "zebra/zebra_cli.h"
#include "zebra/zebra_mirror.h"
#include "zebra/zebra_switch.h"
#include "zebra/zebra_mirror_cli_clippy.c"


static void mirror_cli_session_xpath(uint8_t id, char *buf, size_t len)
{
	snprintf(buf, len, "/frr-zebra:zebra/switch/mirror/session[id='%u']",
		 id);
}

static bool mirror_cli_session_exists(struct vty *vty, uint8_t id)
{
	char xpath[XPATH_MAXLEN];

	mirror_cli_session_xpath(id, xpath, sizeof(xpath));

	if (vty && vty->candidate_config &&
	    yang_dnode_exists(vty->candidate_config->dnode, xpath))
		return true;
	if (running_config && yang_dnode_exists(running_config->dnode, xpath))
		return true;

	return false;
}

static const struct lyd_node *mirror_cli_dnode(struct vty *vty,
					       const char *xpath)
{
	const struct lyd_node *dnode;

	if (!vty || !vty->candidate_config || !xpath)
		return NULL;

	dnode = yang_dnode_get(vty->candidate_config->dnode, xpath);
	if (dnode)
		return dnode;

	if (running_config)
		return yang_dnode_get(running_config->dnode, xpath);

	return NULL;
}

static const char *mirror_cli_dir_str(enum zebra_mirror_dir dir)
{
	switch (dir) {
	case ZEBRA_MIRROR_DIR_RX:
		return "rx";
	case ZEBRA_MIRROR_DIR_TX:
		return "tx";
	case ZEBRA_MIRROR_DIR_BOTH:
		return "both";
	}
	return "both";
}

static enum zebra_mirror_dir mirror_cli_parse_dir(const char *dir)
{
	if (!dir || !strcmp(dir, "both"))
		return ZEBRA_MIRROR_DIR_BOTH;
	if (!strcmp(dir, "rx"))
		return ZEBRA_MIRROR_DIR_RX;
	return ZEBRA_MIRROR_DIR_TX;
}

static int mirror_cli_source_dir(struct vty *vty, uint8_t id,
				 const char *ifname)
{
	char xpath[XPATH_MAXLEN];
	const struct lyd_node *dnode;

	snprintf(xpath, sizeof(xpath),
		 "/frr-zebra:zebra/switch/mirror/session[id='%u']/source[interface='%s']/direction",
		 id, ifname);
	dnode = mirror_cli_dnode(vty, xpath);
	if (!dnode)
		return -1;

	return yang_dnode_get_enum(dnode, NULL);
}

static void mirror_cli_enqueue_session(struct vty *vty, uint8_t id)
{
	char xpath[XPATH_MAXLEN];

	if (mirror_cli_session_exists(vty, id))
		return;

	mirror_cli_session_xpath(id, xpath, sizeof(xpath));
	nb_cli_enqueue_change(vty, xpath, NB_OP_CREATE, NULL);
}

struct mirror_use_ctx {
	const char *ifname;
	uint8_t exclude_id;
	bool found;
};

static int mirror_cli_source_use_cb(const struct lyd_node *dnode, void *arg)
{
	struct mirror_use_ctx *ctx = arg;
	const struct lyd_node *sess;
	const char *ifname = yang_dnode_get_string(dnode, "interface");

	sess = yang_dnode_get_parent(dnode, "session");
	if (!sess || !ifname || strcmp(ifname, ctx->ifname))
		return YANG_ITER_CONTINUE;

	if (ctx->exclude_id &&
	    yang_dnode_get_uint8(sess, "id") == ctx->exclude_id)
		return YANG_ITER_CONTINUE;

	ctx->found = true;
	return YANG_ITER_STOP;
}

static int mirror_cli_dest_use_cb(const struct lyd_node *dnode, void *arg)
{
	struct mirror_use_ctx *ctx = arg;
	const struct lyd_node *sess;
	const char *ifname = yang_dnode_get_string(dnode, NULL);

	sess = yang_dnode_get_parent(dnode, "session");
	if (!sess || !ifname || strcmp(ifname, ctx->ifname))
		return YANG_ITER_CONTINUE;

	if (ctx->exclude_id &&
	    yang_dnode_get_uint8(sess, "id") == ctx->exclude_id)
		return YANG_ITER_CONTINUE;

	ctx->found = true;
	return YANG_ITER_STOP;
}

static bool mirror_cli_used_as_source(struct vty *vty, const char *ifname,
				      uint8_t exclude_id)
{
	struct mirror_use_ctx ctx = {
		.ifname = ifname,
		.exclude_id = exclude_id,
	};

	if (vty->candidate_config)
		yang_dnode_iterate(
			mirror_cli_source_use_cb, &ctx,
			vty->candidate_config->dnode,
			"/frr-zebra:zebra/switch/mirror/session/source");
	if (!ctx.found && running_config)
		yang_dnode_iterate(
			mirror_cli_source_use_cb, &ctx, running_config->dnode,
			"/frr-zebra:zebra/switch/mirror/session/source");

	return ctx.found;
}

static bool mirror_cli_used_as_dest(struct vty *vty, const char *ifname,
				    uint8_t exclude_id)
{
	struct mirror_use_ctx ctx = {
		.ifname = ifname,
		.exclude_id = exclude_id,
	};

	if (vty->candidate_config)
		yang_dnode_iterate(
			mirror_cli_dest_use_cb, &ctx,
			vty->candidate_config->dnode,
			"/frr-zebra:zebra/switch/mirror/session/destination/interface");
	if (!ctx.found && running_config)
		yang_dnode_iterate(
			mirror_cli_dest_use_cb, &ctx, running_config->dnode,
			"/frr-zebra:zebra/switch/mirror/session/destination/interface");

	return ctx.found;
}

DEFPY_YANG(monitor_session_source, monitor_session_source_cmd,
	   "monitor session (1-16)$session source interface IFNAME$ifname [<rx|tx|both>$dir]",
	   "Configure port mirroring\n"
	   "SPAN session\n"
	   "Session number\n"
	   "Mirror source\n"
	   "Source interface\n"
	   "Interface name\n"
	   "Mirror received packets\n"
	   "Mirror transmitted packets\n"
	   "Mirror both directions (default)\n")
{
	char xpath[XPATH_MAXLEN];
	char src[XPATH_MAXLEN];
	enum zebra_mirror_dir d = mirror_cli_parse_dir(dir);

	if (mirror_cli_used_as_dest(vty, ifname, 0)) {
		vty_out(vty, "%% Interface %s is a SPAN destination\n",
			ifname);
		return CMD_WARNING;
	}

	/* Interface existence/type is validated by the northbound callback;
	 * mgmtd does not necessarily have the interface list. */
	mirror_cli_enqueue_session(vty, session);
	mirror_cli_session_xpath(session, xpath, sizeof(xpath));
	snprintf(src, sizeof(src), "%s/source[interface='%s']", xpath, ifname);

	if (!mirror_cli_dnode(vty, src))
		nb_cli_enqueue_change(vty, src, NB_OP_CREATE, NULL);

	snprintf(xpath, sizeof(xpath), "%s/direction", src);
	nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY,
			      d == ZEBRA_MIRROR_DIR_RX
				      ? "rx"
				      : (d == ZEBRA_MIRROR_DIR_TX ? "tx" : "both"));

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_monitor_session_source, no_monitor_session_source_cmd,
	   "no monitor session (1-16)$session source interface IFNAME$ifname [<rx|tx|both>$dir]",
	   NO_STR
	   "Configure port mirroring\n"
	   "SPAN session\n"
	   "Session number\n"
	   "Mirror source\n"
	   "Source interface\n"
	   "Interface name\n"
	   "Remove the receive-only source\n"
	   "Remove the transmit-only source\n"
	   "Remove the whole source (default)\n")
{
	char xpath[XPATH_MAXLEN];
	char src[XPATH_MAXLEN];
	int current;

	if (!mirror_cli_session_exists(vty, session)) {
		vty_out(vty, "%% SPAN session %u does not exist\n", (unsigned)session);
		return CMD_WARNING;
	}

	mirror_cli_session_xpath(session, xpath, sizeof(xpath));
	snprintf(src, sizeof(src), "%s/source[interface='%s']", xpath, ifname);
	if (!mirror_cli_dnode(vty, src)) {
		vty_out(vty, "%% Interface %s is not a source of session %u\n",
			ifname, (unsigned)session);
		return CMD_WARNING;
	}

	if (!dir || !strcmp(dir, "both")) {
		nb_cli_enqueue_change(vty, src, NB_OP_DESTROY, NULL);
		return nb_cli_apply_changes(vty, NULL);
	}

	current = mirror_cli_source_dir(vty, session, ifname);
	if (current < 0)
		current = ZEBRA_MIRROR_DIR_BOTH;
	if (current == ZEBRA_MIRROR_DIR_BOTH) {
		snprintf(xpath, sizeof(xpath), "%s/direction", src);
		nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY,
				      !strcmp(dir, "rx") ? "tx" : "rx");
	} else if ((current == ZEBRA_MIRROR_DIR_RX && !strcmp(dir, "rx")) ||
		   (current == ZEBRA_MIRROR_DIR_TX && !strcmp(dir, "tx"))) {
		nb_cli_enqueue_change(vty, src, NB_OP_DESTROY, NULL);
	}

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(monitor_session_destination, monitor_session_destination_cmd,
	   "monitor session (1-16)$session destination interface IFNAME$ifname",
	   "Configure port mirroring\n"
	   "SPAN session\n"
	   "Session number\n"
	   "Mirror destination\n"
	   "Destination interface\n"
	   "Interface name\n")
{
	char xpath[XPATH_MAXLEN];
	char dst[XPATH_MAXLEN];

	if (mirror_cli_used_as_source(vty, ifname, 0)) {
		vty_out(vty, "%% Interface %s is a SPAN source\n", ifname);
		return CMD_WARNING;
	}
	if (mirror_cli_used_as_dest(vty, ifname, session)) {
		vty_out(vty, "%% Interface %s is already used by a SPAN session\n",
			ifname);
		return CMD_WARNING;
	}

	mirror_cli_enqueue_session(vty, session);
	mirror_cli_session_xpath(session, xpath, sizeof(xpath));
	snprintf(dst, sizeof(dst), "%s/destination", xpath);

	if (!mirror_cli_dnode(vty, dst))
		nb_cli_enqueue_change(vty, dst, NB_OP_CREATE, NULL);

	snprintf(xpath, sizeof(xpath), "%s/interface", dst);
	nb_cli_enqueue_change(vty, xpath, NB_OP_MODIFY, ifname);

	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_monitor_session_destination, no_monitor_session_destination_cmd,
	   "no monitor session (1-16)$session destination interface IFNAME$ifname",
	   NO_STR
	   "Configure port mirroring\n"
	   "SPAN session\n"
	   "Session number\n"
	   "Mirror destination\n"
	   "Destination interface\n"
	   "Interface name\n")
{
	char xpath[XPATH_MAXLEN];
	char dst[XPATH_MAXLEN];

	if (!mirror_cli_session_exists(vty, session)) {
		vty_out(vty, "%% SPAN session %u does not exist\n", (unsigned)session);
		return CMD_WARNING;
	}

	mirror_cli_session_xpath(session, xpath, sizeof(xpath));
	snprintf(dst, sizeof(dst), "%s/destination", xpath);
	if (!mirror_cli_dnode(vty, dst)) {
		vty_out(vty, "%% SPAN session %u has no destination\n",
			(unsigned)session);
		return CMD_WARNING;
	}

	nb_cli_enqueue_change(vty, dst, NB_OP_DESTROY, NULL);
	return nb_cli_apply_changes(vty, NULL);
}

DEFPY_YANG(no_monitor_session, no_monitor_session_cmd,
	   "no monitor session (1-16)$session",
	   NO_STR
	   "Configure port mirroring\n"
	   "SPAN session\n"
	   "Session number\n")
{
	char xpath[XPATH_MAXLEN];

	if (!mirror_cli_session_exists(vty, session)) {
		vty_out(vty, "%% SPAN session %u does not exist\n", (unsigned)session);
		return CMD_WARNING;
	}

	mirror_cli_session_xpath(session, xpath, sizeof(xpath));
	nb_cli_enqueue_change(vty, xpath, NB_OP_DESTROY, NULL);

	return nb_cli_apply_changes(vty, NULL);
}

/* -------------------------------------------------------------------------
 * Configuration write
 * ------------------------------------------------------------------------- */

struct mirror_show_ctx {
	struct vty *vty;
	uint8_t id;
};

static int mirror_cli_show_source_cb(const struct lyd_node *dnode, void *arg)
{
	struct mirror_show_ctx *ctx = arg;
	const char *ifname = yang_dnode_get_string(dnode, "interface");
	enum zebra_mirror_dir dir = ZEBRA_MIRROR_DIR_BOTH;

	if (yang_dnode_exists(dnode, "direction"))
		dir = yang_dnode_get_enum(dnode, "direction");

	vty_out(ctx->vty, "monitor session %u source interface %s %s\n",
		ctx->id, ifname, mirror_cli_dir_str(dir));

	return YANG_ITER_CONTINUE;
}

void zebra_mirror_cli_show_session(struct vty *vty,
				   const struct lyd_node *dnode,
				   bool show_defaults)
{
	struct mirror_show_ctx ctx = {
		.vty = vty,
		.id = yang_dnode_get_uint8(dnode, "id"),
	};
	const char *ifname;

	(void)show_defaults;

	yang_dnode_iterate(mirror_cli_show_source_cb, &ctx, dnode, "source");

	if (yang_dnode_exists(dnode, "destination/interface")) {
		ifname = yang_dnode_get_string(dnode,
					       "destination/interface");
		vty_out(vty, "monitor session %u destination interface %s\n",
			ctx.id, ifname);
	}
}

void zebra_mirror_cli_init(void)
{
	install_element(CONFIG_NODE, &monitor_session_source_cmd);
	install_element(CONFIG_NODE, &no_monitor_session_source_cmd);
	install_element(CONFIG_NODE, &monitor_session_destination_cmd);
	install_element(CONFIG_NODE, &no_monitor_session_destination_cmd);
	install_element(CONFIG_NODE, &no_monitor_session_cmd);
}
