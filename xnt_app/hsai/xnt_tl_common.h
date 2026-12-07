#ifndef XNT_TL_COMMON_H
#define XNT_TL_COMMON_H

#include "sal_types.h"

#if 0
typedef unsigned char           uint8;
typedef unsigned short          uint16;
typedef unsigned long int       uint32;
typedef unsigned long long int  uint64;
typedef int                     bool;

#ifndef TRUE
#define TRUE 1
#endif

#ifndef FALSE
#define FALSE 0
#endif

#ifndef NULL
#define NULL 0
#endif

typedef uint8 mac_addr_t[6];
typedef uint32 ip_addr_t;
typedef uint32 ipv6_addr_t[4];

#endif

#define XNT_TL_TPID_8021Q  0x8100
#define XNT_TL_TPID_8021AD  0x88A8
#define XNT_TL_TPID_LEGACY  0x9100

#endif