// SPDX-License-Identifier: GPL-2.0-or-later

#ifndef _ZEBRA_CLI_H
#define _ZEBRA_CLI_H 1

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

struct lyd_node;
struct vty;

extern const struct frr_yang_module_info frr_zebra_cli_info;

void zebra_cli_init(void);
void zebra_switch_cli_init(void);

void zebra_switch_cli_show_vlan(struct vty *vty,
				const struct lyd_node *dnode,
				bool show_defaults);
void zebra_switch_cli_show_switchport(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults);
void zebra_switch_cli_show_mode(struct vty *vty,
				const struct lyd_node *dnode,
				bool show_defaults);
void zebra_switch_cli_show_access_vlan(struct vty *vty,
				       const struct lyd_node *dnode,
				       bool show_defaults);
void zebra_switch_cli_show_native_vlan(struct vty *vty,
				       const struct lyd_node *dnode,
				       bool show_defaults);
void zebra_switch_cli_show_allow_vlan(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults);
void zebra_switch_cli_show_aging_time(struct vty *vty,
				      const struct lyd_node *dnode,
				      bool show_defaults);
void zebra_switch_cli_show_static(struct vty *vty,
				  const struct lyd_node *dnode,
				  bool show_defaults);

#ifdef __cplusplus
}
#endif

#endif
