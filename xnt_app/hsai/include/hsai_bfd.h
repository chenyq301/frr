#ifndef HSAI_BFD_H
#define HSAI_BFD_H

#include "hsai.h"

#define HSAI_BFD_SESSION_TREE p_bfd_master->bfd_session_tree
#define HSAI_BFD_VRF_ILOOP_PORT_TREE p_bfd_master->vrf_iloop_port_tree

#define HSAI_BFD_SESSION_LEARNING_DISCR 0

#define HSAI_BFD_MODULE_LOG_DEBUG(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_DEBUG, HSAI_DEBUG_MODULE_BFD, fmt, ##args)

#define HSAI_BFD_MODULE_LOG_INFO(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_INFO, HSAI_DEBUG_MODULE_BFD, fmt, ##args)

#define HSAI_BFD_MODULE_LOG_WARN(fmt, args...)                                                                         \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_WARN, HSAI_DEBUG_MODULE_BFD, fmt, ##args)

#define HSAI_BFD_MODULE_LOG_ERROR(fmt, args...)                                                                        \
    HSAI_DEBUG_WRITE_FILE(HSAI_LEVEL_ERR, HSAI_DEBUG_MODULE_BFD, fmt, ##args)

#define HSAI_BFD_PTR_CHECK(ptr)                                                                                        \
    {                                                                                                                  \
        if (NULL == ptr)                                                                                               \
        {                                                                                                              \
            HSAI_BFD_MODULE_LOG_ERROR("invalid ptr %p.", ptr);                                                         \
            return HSAI_E_INVALID_PARAM;                                                                               \
        }                                                                                                              \
    }

#define HSAI_BFD_ERROR_RETURN(op)                                                                                      \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_BFD_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
            return (rv);                                                                                               \
        }                                                                                                              \
    }

#define HSAI_BFD_ERROR_GOTO(op, label)                                                                                 \
    {                                                                                                                  \
        int rv_e = (op);                                                                                               \
        if (rv_e < 0)                                                                                                  \
        {                                                                                                              \
            HSAI_BFD_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv_e), rv_e);                  \
            goto label;                                                                                                \
        }                                                                                                              \
    }

#define HSAI_BFD_ERROR_DO_NOTHING(op)                                                                                  \
    {                                                                                                                  \
        int32 rv = (op);                                                                                               \
        if (rv < 0)                                                                                                    \
        {                                                                                                              \
            HSAI_BFD_MODULE_LOG_ERROR("Error Happened!! %s, ret:%d", ctc_get_error_desc(rv), rv);                      \
        }                                                                                                              \
    }

enum hsai_bfd_local_flag_e
{
    HSAI_BFD_LOCAL_FLAG_NONE = 0x00000000,
    HSAI_BFD_LOCAL_FLAG_MEP_EN = 0x00000001,
    HSAI_BFD_LOCAL_FLAG_MEP_ON_CPU = 0x00000002,
    HSAI_BFD_LOCAL_FLAG_IP_SINGLE_HOP = 0x00000004,
    HSAI_BFD_LOCAL_FLAG_BINDING_EN = 0x00000008,
    HSAI_BFD_LOCAL_FLAG_CC_EN = 0x00000010,
	HSAI_BFD_LOCAL_FLAG_SBFD_INITIATOR = 0x00000020,
	HSAI_BFD_LOCAL_FLAG_SBFD_REFLECT = 0x00000040,
	HSAI_BFD_LOCAL_FLAG_ALL = 0x00000080,
};
typedef enum hsai_bfd_local_flag_e hsai_bfd_local_flag_t;

enum hsai_bfd_remote_flag_e
{
    HSAI_BFD_REMOTE_FLAG_NONE = 0x00000000,
    HSAI_BFD_REMOTE_FLAG_MEP_EN = 0x00000001,
	HSAI_BFD_REMOTE_FLAG_SBFD_REFLECT = 0x00000002,
	HSAI_BFD_REMOTE_FLAG_ALL = 0x00000004
};
typedef enum hsai_bfd_remote_flag_e hsai_bfd_remote_flag_t;

enum hsai_bfd_nh_type_e
{
    HSAI_BFD_NH_TYPE_ROUTE,    /** BFD nexthop lookup with fib */
	HSAI_BFD_NH_TYPE_SR_POLICY, /** BFD nexhtop lookup with srv6 sr policy */
	HSAI_BFD_NH_TYPE_REFLECT,	/** SBFD nexthop lookup with iloop port */
};
typedef enum hsai_bfd_nh_type_e hsai_bfd_nh_type_t;

struct hsai_ipv6_bfd_session_info_s
{
    uint32 local_flag;
    uint8 local_diag;
    uint8 local_state;
    uint8 local_detect_mult;
    uint32 local_discr;
    uint16 desired_min_tx_interval;
    uint8 ttl;
    uint8 cos;
    uint16 bfd_src_port;

    uint32 remote_flag;
    uint32 remote_discr;
    uint16 required_min_rx_interval;
    uint8 remote_diag;
    uint8 remote_state;
    uint8 remote_detect_mult;

    hsai_bfd_nh_type_t nh_type;
    uint8 strip_seg_len;

    ipv6_addr_t ipv6_sa;
    ipv6_addr_t ipv6_da;
	
	uint32 policy_id;

    uint16 vrf_id;
};
typedef struct hsai_ipv6_bfd_session_info_s hsai_ipv6_bfd_session_info_t;

enum hsai_bfd_diag_e
{
    HSAI_BFD_DIAG_NONE = 0,                          /** BFD No Diagnostic */
    HSAI_BFD_DIAG_TIME_EXPIRED = 1,                  /** BFD Control Detection Time Expired */
    HSAI_BFD_DIAG_ECHO_FAIL = 2,                     /** BFD Echo Function Failed */
    HSAI_BFD_DIAG_NEIGHBOR_DOWN = 3,                 /** BFD Neighbor Signaled Session Down */
    HSAI_BFD_DIAG_FORWARDING_RESET = 4,              /** BFD Forwarding Plane Reset */
    HSAI_BFD_DIAG_PATH_DOWN = 5,                     /** BFD Path Down */
    HSAI_BFD_DIAG_CONCATENTED_PATH_DOWN = 6,         /** BFD Concatenated Path Down */
    HSAI_BFD_DIAG_ADMINISTRATIVELY_DOWN = 7,         /** BFD Administratively Down */
    HSAI_BFD_DIAG_REVERSE_CONCATENTED_PATH_DOWN = 8, /** BFD Reverse Concatenated Path Down */
    HSAI_BFD_DIAG_MIS_CONNECT = 9,                   /** BFD mis-connectivity defect */
    HSAI_BFD_DIAG_MAX = 31
};
typedef enum hsai_bfd_diag_e hsai_bfd_diag_t;

enum hsai_bfd_state_e
{
    HSAI_BFD_STATE_ADMIN_DOWN = 0, /** BFD session state admin down */
    HSAI_BFD_STATE_DOWN = 1,       /** BFD session state down */
    HSAI_BFD_STATE_INIT = 2,       /** BFD session state init */
    HSAI_BFD_STATE_UP = 3          /** BFD session state up */
};
typedef enum hsai_bfd_state_e hsai_bfd_state_t;

enum hsai_bfd_local_update_type_e
{
    HSAI_BFD_LOCAL_UPDATE_TYPE_NONE,            /** Update local mep none */
    HSAI_BFD_LOCAL_UPDATE_TYPE_SESSION_EN,      /** session enable */
    HSAI_BFD_LOCAL_UPDATE_TYPE_CC_EN,           /** BFD CC tx enable */
    HSAI_BFD_LOCAL_UPDATE_TYPE_TX_COS_EXP,      /** Transmit tos/exp/dscp value */
    HSAI_BFD_LOCAL_UPDATE_TYPE_TX_TIMER,        /** Update desired min tx interval & detection interval multiplier */
    HSAI_BFD_LOCAL_UPDATE_TYPE_ACTUAL_TX_TIMER, /** acutal tx interval */
    HSAI_BFD_LOCAL_UPDATE_TYPE_DIAG,            /** local diagnostic code */
    HSAI_BFD_LOCAL_UPDATE_TYPE_STATE,           /** local state, refer to hsai_bfd_state_t */
    HSAI_BFD_LOCAL_UPDATE_TYPE_TX_RX_TIMER,     /** Update desired min tx interval and detection interval multiplier ,
                                                   update required min rx interval and remote detection interval multiplier
                                                 */
    HSAI_BFD_LOCAL_UPDATE_TYPE_SESSION_ON_CPU,  /** If set, indicate local mep is proc by software not by asic */
	HSAI_BFD_LOCAL_UPDATE_TYPE_FRR_ADD, 		/** Add session for switch while state update */
	HSAI_BFD_LOCAL_UPDATE_TYPE_FRR_DEL, 		/** Delete session for switch while state update */
    HSAI_BFD_LOCAL_UPDATE_TYPE_MAX
};
typedef enum hsai_bfd_local_update_type_e hsai_bfd_local_update_type_t;

enum hsai_bfd_remote_update_type_e
{
    HSAI_BFD_REMOTE_UPDATE_TYPE_NONE,       /** None */
    HSAI_BFD_REMOTE_UPDATE_TYPE_SESSION_EN, /** Remote mep enable */
    HSAI_BFD_REMOTE_UPDATE_TYPE_RX_TIMER,   /** Update required min rx interval, can't update remote detection interval
                                               multiplier */
    HSAI_BFD_REMOTE_UPDATE_TYPE_ACTUAL_RX_TIMER, /** Acutal rx interval */
    HSAI_BFD_REMOTE_UPDATE_TYPE_STATE,           /** Remote session state, refer to hsai_bfd_state_t */
    HSAI_BFD_REMOTE_UPDATE_TYPE_DISCR,           /** Remote mep discriminator */
    HSAI_BFD_REMOTE_UPDATE_TYPE_MAX
};
typedef enum hsai_bfd_remote_update_type_e hsai_bfd_remote_update_type_t;

struct hsai_ipv6_bfd_session_info_update_s
{
    uint32 local_discr; /** BFD local discr */
    uint8 is_local;     /** Update bfd session local info or remote info */

    uint32 update_type;  /** Refer to hsai_bfd_local_update_type_t & hsai_bfd_remote_update_type_t */
    uint32 update_value; /** Update value */

    uint16 tx_min_interval; /** BFD local min tx interval */
    uint8 tx_detect_mult;   /** BFD local detection time multiplier */

    uint16 rx_min_interval; /** BFD remote min rx interval */
    uint8 rx_detect_mult;   /** BFD remote detection time multiplier */
};
typedef struct hsai_ipv6_bfd_session_info_update_s hsai_ipv6_bfd_session_info_update_t;

enum hsai_bfd_session_flag_e
{
    HSAI_BFD_SESSION_FLAG_NONE = 0x00000000,
    HSAI_BFD_SESSION_FLAG_ALREADLY = 0x00000001,
};
typedef enum hsai_bfd_session_flag_e hsai_bfd_session_flag_t;

struct hsai_bfd_session_s
{
    uint32 flag;
    uint32 lmep_index;
    uint32 rmep_index;

    uint32 nexthop_id;  /** BFD pkt output nexthop */

    /** srv6 bfd resource */
    uint32 scl_id;
    uint32 src_cid;
    uint32 first_stage_acl_id;
    uint32 second_stage_acl_id;
    uint32 metadata;
    uint32 rencap_nhid;
    uint32 iloop_port;
    uint32 iloop_metadata_nhid;

    hsai_ipv6_bfd_session_info_t ipv6_session_info;
	struct ctc_avl_tree *frr_session_tree;
};
typedef struct hsai_bfd_session_s hsai_bfd_session_t;

struct hsai_bfd_frr_session_s
{
    uint32 frr_session_id;
};
typedef struct hsai_bfd_frr_session_s hsai_bfd_frr_session_t;

struct hsai_bfd_master_s
{
    struct ctc_avl_tree *bfd_session_tree;
	struct ctc_avl_tree *vrf_iloop_port_tree;
};
typedef struct hsai_bfd_master_s hsai_bfd_master_t;

struct hsai_bfd_iloop_port_s
{
    uint16 vrf_id;

    uint32 iloop_port;
    uint32 iloop_port_misc_nexthop;
    
    uint32 iloop_misc_nh_ref_count;
};
typedef struct hsai_bfd_iloop_port_s hsai_bfd_iloop_port_t;


int hsai_bfd_module_init(hsai_master_t *hsai_master);

int hsai_bfd_status_update_isr(ctc_oam_event_entry_t *oam_event);

int hsai_bfd_ipv6_session_entry_add(hsai_ipv6_bfd_session_info_t *session_info);

int hsai_bfd_ipv6_session_entry_update(hsai_ipv6_bfd_session_info_update_t *session_update_info);

int hsai_bfd_ipv6_session_entry_del(uint32 local_discr);

hsai_bfd_session_t *hsai_bfd_session_search(uint32 local_discr);

int hsai_bfd_session_dump_all(avl_traversal_fn fn, void *data);

int hsai_bfd_ipv6_session_entry_update_frr(hsai_ipv6_bfd_session_info_update_t *session_update_info);
int hsai_bfd_frr_session_avl_cmp(void *data1, void *data2);

#endif
