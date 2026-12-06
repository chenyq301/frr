// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * HSL Mirror (local SPAN) object layer.
 *
 * The HSL owns the platform-independent session/source/destination model:
 *   - FRR session id 1..16  <-> HSAI session_id 0..3
 *   - Linux ifindex         -> HSAI port_index
 *   - ingress/egress/both direction mapping
 *   - capability checks (max sessions, stats)
 *   - sync/clear/rollback against the HSAI boundary
 *
 * The SDK boundary is hsl_sdk_ctc.c; it calls xnt_tl_mirror_* on a board and
 * keeps the direct ctc_mirror_* calls as commented reference code.
 */

#ifndef HSL_MIRROR_H
#define HSL_MIRROR_H

#include "hsl_sdk_ctc.h"
#include "hsl_types.h"

#define HSL_MIRROR_MAX_SESSIONS 16
#define HSL_MIRROR_MAX_SOURCES 64
#define HSL_MIRROR_MAX_PORTS 256

enum hsl_mirror_dir {
	HSL_MIRROR_DIR_INGRESS = 0,
	HSL_MIRROR_DIR_EGRESS,
	HSL_MIRROR_DIR_BOTH,
};

enum hsl_mirror_session_type {
	HSL_MIRROR_SESSION_LOCAL_SPAN = 0,
};

struct hsl_mirror_source {
	bool used;
	char ifname[HSL_IFNAME_LEN];
	uint32_t ifindex;
	uint32_t port_index; /* HSAI port_index; resolved from ifindex if 0 */
	uint8_t dir;         /* hsl_mirror_dir */
};

struct hsl_mirror_session {
	bool used;
	uint8_t id;   /* 1..HSL_MIRROR_MAX_SESSIONS */
	uint8_t type; /* hsl_mirror_session_type */
	char dest_ifname[HSL_IFNAME_LEN];
	uint32_t dest_ifindex;
	uint32_t dest_port_index;
	uint16_t source_count;
	struct hsl_mirror_source sources[HSL_MIRROR_MAX_SOURCES];
	bool installed;
	int last_error;
};

void hsl_mirror_init(void);
void hsl_mirror_fini(void);

/* Backend capabilities. */
int hsl_mirror_max_sessions(void);
bool hsl_mirror_supports_stats(void);

/* Session convergence.  The caller owns the desired state; the HSL stores a
 * copy for show/dump and retries. */
int hsl_mirror_session_sync(const struct hsl_mirror_session *s);
int hsl_mirror_session_clear(uint8_t id);

int hsl_mirror_stats(const struct hsl_mirror_source *src, uint64_t *packets_rx,
		     uint64_t *bytes_rx, uint64_t *packets_tx,
		     uint64_t *bytes_tx);

struct hsl_mirror_session *hsl_mirror_lookup(uint8_t id);
void hsl_mirror_dump(void);

const char *hsl_mirror_dir_str(uint8_t dir);

#endif /* HSL_MIRROR_H */
