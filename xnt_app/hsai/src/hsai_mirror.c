#include "include/hsai_mirror.h"
#include "ctc_api.h"
#include "include/hsai_if.h"

extern int32 
sys_usw_mirror_show_brief(uint8 lchip);


int hsai_mirror_src_port_add(uint8_t gport, xnt_tl_mirror_dir_t dir, uint8 session_id)
{
    ctc_direction_t e_dir = CTC_BOTH_DIRECTION;

    if(XNT_TL_MIRROR_DIR_INGRESS == dir)
    {
        e_dir = CTC_INGRESS;
    }
    else if(XNT_TL_MIRROR_DIR_EGRESS == dir)
    {
        e_dir = CTC_EGRESS;
    }
    else if(XNT_TL_MIRROR_DIR_BOTH_DIRECTION == dir)
    {
        e_dir = CTC_BOTH_DIRECTION;
    }



    HSAI_PORT_ERROR_RETURN(ctc_mirror_set_port_en(gport, e_dir, TRUE, session_id));

    return HSAI_E_NONE;
}

int hsai_mirror_src_port_del(uint8_t gport, xnt_tl_mirror_dir_t dir, uint8 session_id)
{
    ctc_direction_t e_dir = CTC_BOTH_DIRECTION;

    if(XNT_TL_MIRROR_DIR_INGRESS == dir)
    {
        e_dir = CTC_INGRESS;
    }
    else if(XNT_TL_MIRROR_DIR_EGRESS == dir)
    {
        e_dir = CTC_EGRESS;
    }
    else if(XNT_TL_MIRROR_DIR_BOTH_DIRECTION == dir)
    {
        e_dir = CTC_BOTH_DIRECTION;
    }


    HSAI_PORT_ERROR_RETURN(ctc_mirror_set_port_en(gport, e_dir, FALSE, 0));

    return HSAI_E_NONE;
}

int hsai_mirror_dst_port_add(uint8_t gport, uint8 session_id)
{
    ctc_mirror_dest_t st_dest;

    sal_memset(&st_dest, 0, sizeof(ctc_mirror_dest_t));

    st_dest.dest_gport = gport;
    st_dest.session_id = session_id;
    st_dest.dir = CTC_BOTH_DIRECTION;
    st_dest.type = CTC_MIRROR_L2SPAN_SESSION;

    HSAI_PORT_ERROR_RETURN(ctc_mirror_add_session(&st_dest));


    return HSAI_E_NONE;
}

int hsai_mirror_dst_port_del(uint8 session_id)
{
    ctc_mirror_dest_t st_dest;

    sal_memset(&st_dest, 0, sizeof(ctc_mirror_dest_t));

    st_dest.dest_gport = session_id;
    st_dest.dir = CTC_BOTH_DIRECTION;
    st_dest.type = CTC_MIRROR_L2SPAN_SESSION;

    HSAI_PORT_ERROR_RETURN(ctc_mirror_remove_session(&st_dest));

    return HSAI_E_NONE;
}

int hsai_mirror_info_getall(uint8 lchip)
{
    HSAI_PORT_ERROR_RETURN(sys_usw_mirror_show_brief(lchip));
    return HSAI_E_NONE;
}

