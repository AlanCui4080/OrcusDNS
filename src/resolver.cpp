#include "resolver.hpp"
#include <cstddef>
#include <cstdint>
#include <exception>
#include <spdlog/fmt/bin_to_hex.h>
#include <spdlog/spdlog.h>

#include "message.hpp"
#include <stdexcept>
#include <string>

using namespace orcusdns;

name::name(uint8_t* message, uint8_t* name_ptr, size_t message_len)
{
    do
    {
        if (*name_ptr > 63)
        {
            // 4.1.4. Message compression
            if ((*name_ptr & 0b11000000) != 0b11000000)
                throw std::logic_error("unsupported compression scheme");

            auto compression_source_ptr = message + (*name_ptr & 0b00111111);

            if (compression_source_ptr + 1 > message + message_len)
                throw std::overflow_error("compression_source_ptr + 1 > message + message_len");

            auto compression_source_name = name{ message, compression_source_ptr, message_len };

            _name.append(compression_source_name.to_string());

            //             In this scheme, an entire domain name or a list of labels at
            // the end of a domain name is replaced with a pointer to a prior occurance
            // of the same name.

            // so break directly
            break;
        }

        if (name_ptr + *name_ptr + 1 > message + message_len)
            throw std::overflow_error("name_ptr + *name_ptr + 1 > message + message_len");

        _name.append(reinterpret_cast<const char*>(name_ptr + 1), *name_ptr);
        _name.append(".");

        name_ptr += (*name_ptr + 1);

    } while (*name_ptr > 0 && name_ptr < message + message_len);

    _endp = name_ptr + 1;
}

std::string name::to_string()
{
    return _name;
}

uint8_t* name::end()
{
    return _endp;
}

resolver::resolver(config& config)
    : _config(config)
{
    for (char i = 'a'; i <= 'm'; i++)
    {
        auto root_server_string4 = config.get<std::string>("dns.root." + std::string{ i } + ".v4");
        auto root_server_string6 = config.get<std::string>("dns.root." + std::string{ i } + ".v6");

        asio::ip::make_address(root_server_string4);
    }
}

void resolver::resolve(uint8_t* buffer, size_t len)
{
    auto header_ptr = reinterpret_cast<dns_header*>(buffer);

    if (header_ptr->aa || header_ptr->tc || header_ptr->qr || header_ptr->ancount ||
        header_ptr->nscount)
    {
        // a query shouldn't be a response, be truncated
        // be a Authoritative Answer or be Recursion Available
        spdlog::info("resolver::query: ID 0x{:X} is a invalid query", header_ptr->id.value());

        if (header_ptr->aa)
            spdlog::debug(
                "resolver::query: ID 0x{:X} is marked as Authoritative", header_ptr->id.value()
            );
        if (header_ptr->tc)
            spdlog::debug(
                "resolver::query: ID 0x{:X} is marked as Truncated", header_ptr->id.value()
            );
        if (header_ptr->qr)
            spdlog::debug(
                "resolver::query: ID 0x{:X} is marked as a Response", header_ptr->id.value()
            );
        if (header_ptr->ancount)
            spdlog::debug("resolver::query: ID 0x{:X} has Answers", header_ptr->id.value());
        if (header_ptr->nscount)
            spdlog::debug("arcount: ID 0x{:X} has Authority Records", header_ptr->id.value());

        spdlog::debug("resolver::query: {}", spdlog::to_hex(buffer, buffer + len));

        header_ptr->rcode = dns_rcode::FORMERR;
        return;
    }

    if (header_ptr->arcount)
    {
        spdlog::debug("arcount: ID 0x{:X} has additional records, ignored", header_ptr->id.value());
    }

    if (header_ptr->qdcount != 1)
    {
        // this is usually not issued by client nowadays, however the RFC1035
        // requires us to implement it
        spdlog::warn(
            "resolver::query: ID 0x{:X} has multiple questions, which is not implemented yet",
            header_ptr->id.value()
        );
        spdlog::debug("resolver::query: {}", spdlog::to_hex(buffer, buffer + len));

        header_ptr->rcode = dns_rcode::NOTIMP;
        return;
    }

    try
    {
        auto qname  = name{ buffer, buffer + sizeof(dns_header), len };
        auto qinfix = reinterpret_cast<question_infix*>(qname.end());
        spdlog::debug("qdname is parsed as {}", qname.to_string());
        spdlog::debug("qtype is parsed as {}", qinfix->qtype.value());
        spdlog::debug("qclass is parsed as {}", qinfix->qclass.value());
    }
    catch (const std::exception& e)
    {
        spdlog::error("resolver::resolver: name resolve exception: {}", e.what());
        header_ptr->rcode = dns_rcode::FORMERR;
        return;
    }
}