#pragma once

#include "resolver.hpp"
#include <bit>
#include <boost/endian.hpp>
#include <boost/endian/arithmetic.hpp>
#include <boost/predef.h>
#include <cstdint>
#include <span>

#if BOOST_ENDIAN_LITTLE_BYTE
#define _ORCUSDNS_IS_LITTLE_ENDIAN (1)
#elif BOOST_ENDIAN_BIG_BYTE
#define _ORCUSDNS_IS_BIG_ENDIAN (1)
#else
#error "unsupported platform, the endian is neither BIG BYTE nor LITTLE BYTE"
#endif

namespace orcusdns
{
    using big_uint16_t = boost::endian::big_uint16_t;

    enum dns_rcode
    {
        // REC 1035 p.26
        NOERROR  = 0,
        FORMERR  = 1,
        SERVFAIL = 2,
        NXDOMAIN = 3,
        NOTIMP   = 4,
        REFUSED  = 5,

        // YXDOMAIN = 6,
        // XRRSET   = 7,
        // NOTAUTH  = 8,
        // NOTZONE  = 9,
    };

    struct dns_header
    {
        big_uint16_t id; // query unique id
#if _ORCUSDNS_IS_LITTLE_ENDIAN
        uint16_t rcode : 4;    //
        uint16_t reserved : 3; //
        uint16_t ra : 1;       // Recursion Available
        uint16_t rd : 1;       // Recursion Desired
        uint16_t tc : 1;       // TrunCation
        uint16_t aa : 1;       // Authoritative Answer
        uint16_t opcode : 4;   //
        uint16_t qr : 1;       // Query = 0, Response = 1
#elif _ORCUSDNS_IS_BIG_ENDIAN
        uint16_t reserved : 3;
        uint16_t ra : 1;
        uint16_t rd : 1;
        uint16_t tc : 1;
        uint16_t aa : 1;
        uint16_t opcode : 4;
        uint16_t qr : 1;
        uint16_t rcode : 4;
#endif
        big_uint16_t qdcount;
        big_uint16_t ancount;
        big_uint16_t nscount;
        big_uint16_t arcount;
    };

    static_assert(
        sizeof(dns_header) == 12,
        "sizeof struct dns_header is not equal to 12 bytes, is that packed?"
    );

    enum dns_type
    {
        A  = 1,
        NS = 2,
        // MD    = 3, obsoleted by RFC 973
        // MF    = 4, obsoleted by RFC 973
        CNAME = 5,
        SOA   = 6,
        // MB    = 7, unlikely to be ever adopted, RFC2505
        // MG    = 8, unlikely to be ever adopted, RFC2505
        // MR    = 9, unlikely to be ever adopted, RFC2505
        // _NULL = 10, obsoleted by RFC 1035
        // WKS   = 11, obsoleted by RFC 1123
        PTR = 12,
        // HINFO = 13, few used, RFC 8482
        // MINFO = 14, unlikely to be ever adopted, RFC2505
        MX  = 15,
        TXT = 16,

        AAAA = 28,

        // AXFR  = 252, we will not implement it yet
        // MAILB = 253, unlikely to be ever adopted, RFC2505
        // MAILA = 254, obsoleted by RFC 973
        ALL = 255, // RFC 8482

    };

    enum dns_class
    {
        IN = 1,
        CS = 2,
        CH = 3,
        HS = 4,
    };

    struct question_infix
    {
        big_uint16_t qtype;
        big_uint16_t qclass;
    };
    static_assert(
        sizeof(question_infix) == 4,
        "sizeof struct question_infix is not equal to 12 bytes, is that packed?"
    );

    struct record_infix
    {
        big_uint16_t rtype;
        big_uint16_t rclass; // RFC cannonical name is CLASS, but it's a key word in C++
        big_uint16_t ttl;
        big_uint16_t rdlength;
    };
    static_assert(
        sizeof(record_infix) == 8,
        "sizeof struct record_infix is not equal to 12 bytes, is that packed?"
    );
} // namespace orcusdns
