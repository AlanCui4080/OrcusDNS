#include "resolver.hpp"
#include <algorithm>
#include <boost/asio/ip/address.hpp>
#include <boost/asio/ip/address_v6.hpp>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <mutex>
#include <ranges>
#include <shared_mutex>
#include <spdlog/fmt/bin_to_hex.h>
#include <spdlog/spdlog.h>

#include "message.hpp"
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>

using namespace orcusdns;

name::name(uint8_t* message, uint8_t* name_ptr, size_t message_len)
{
    do
    {
        if (*name_ptr > 63)
        {
            // 4.1.4. Message_zone_storage compression
            if ((*name_ptr & 0b11000000) != 0b11000000)
                throw std::logic_error("unsupported compression scheme");

            auto compz_offset = reinterpret_cast<big_uint16_t*>(name_ptr)->value() & 0b00111111;
            auto compz_ptr    = message + compz_offset;

            if (compz_offset >= message_len)
                throw std::overflow_error("compression_source_ptr >= message_len");

            auto compression_source_name = name{ message, compz_ptr, message_len };
            _name.append(compression_source_name.to_string());

            //             In this scheme, an entire domain name or a list of labels at
            // the end of a domain name is replaced with a pointer to a prior occurance
            // of the same name.

            // so break directly
            _endp = name_ptr + 2;
            return;
        }

        if (name_ptr + *name_ptr + 1 > message + message_len)
            throw std::overflow_error("name_ptr + *name_ptr + 1 > message + message_len");

        _name.append(reinterpret_cast<const char*>(name_ptr + 1), *name_ptr);
        _name.append(".");

        name_ptr += (*name_ptr + 1);

    } while (*name_ptr > 0 && name_ptr < message + message_len);
    _endp = name_ptr + 1;
}

const std::string& name::to_string() const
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
    std::vector<orcusdns::record> root_list;
    for (char i = 'a'; i <= 'm'; i++)
    {
        auto root_server_string4 = config.get<std::string>("dns.root." + std::string{ i } + ".v4");
        auto root_server_string6 = config.get<std::string>("dns.root." + std::string{ i } + ".v6");

        record::soa  soa{ name{ std::string{ i } + "root-servers.net." },
                          name{ "" },
                          soa_postfix{ -1, -1, -1, -1, -1 } };
        record_infix infix_soa{ dns_type::TYPE_SOA, dns_class::CLASS_IN, -1, sizeof(soa) };

        record::a    a = asio::ip::make_address_v4(root_server_string4).to_bytes();
        record_infix infix_a{ dns_type::TYPE_A, dns_class::CLASS_IN, -1, sizeof(a) };

        record::aaaa aaaa = asio::ip::make_address_v6(root_server_string6).to_bytes();
        record_infix infix_aaaa{ dns_type::TYPE_AAAA, dns_class::CLASS_IN, -1, sizeof(aaaa) };

        // record       record{ ".", std::move(soa), std::move(infix) };
        root_list.emplace_back(".", std::move(soa), std::move(infix_soa));
        root_list.emplace_back(".", std::move(a), std::move(infix_a));
        root_list.emplace_back(".", std::move(aaaa), std::move(infix_aaaa));
    }

    std::unique_lock storage_lock{ _zone_storage_mutex };
    _zone_storage.emplace(
        std::piecewise_construct,
        std::forward_as_tuple("."),
        std::forward_as_tuple(
            std::piecewise_construct,
            std::forward_as_tuple(),
            std::forward_as_tuple(std::move(root_list))
        )
    );

    _cleaner_thread = std::jthread{ [this]() {
        while (true)
        {
            std::shared_lock lock{ _zone_storage_mutex };
            for (auto& [name, locked_rr_list] : _zone_storage)
            {
                auto& [rr_list_mutex, rr_list] = locked_rr_list;
                rr_list_mutex.lock_shared();
                if (std::ranges::any_of(rr_list, &record::is_expired))
                {
                    std::unique_lock ulock(rr_list_mutex);
                    std::erase_if(rr_list, [](const record& r) { return r.is_expired(); });
                }
                else
                {
                    rr_list_mutex.unlock_shared();
                }
            };
            // TODO add config
            std::this_thread::sleep_for(std::chrono::seconds(2));
        }
    } };
}

resolver::zone_t resolver::resolve(uint8_t* buffer, size_t len)
{
    auto header_ptr   = reinterpret_cast<dns_header*>(buffer);
    header_ptr->rcode = dns_rcode::NOERROR;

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

        throw std::overflow_error("malformed DNS datagram");
    }
    if (header_ptr->arcount)
        spdlog::debug("arcount: ID 0x{:X} has additional records, ignored", header_ptr->id.value());

    if (header_ptr->qdcount != 1)
    {
        // this is usually not issued by client nowadays, however the RFC1035
        // requires us to implement it
        spdlog::warn(
            "resolver::query: ID 0x{:X} has multiple questions, which is not implemented yet",
            header_ptr->id.value()
        );
        spdlog::debug("resolver::query: {}", spdlog::to_hex(buffer, buffer + len));

        throw std::runtime_error("unsupported DNS query, qdcount != 1");
    }

    auto qname  = name{ buffer, buffer + sizeof(dns_header), len };
    auto qinfix = reinterpret_cast<question_infix*>(qname.end());

    spdlog::debug("qdname is parsed as {}", qname.to_string());
    spdlog::debug("qtype is parsed as {}", qinfix->qtype.value());
    spdlog::debug("qclass is parsed as {}", qinfix->qclass.value());

    if (qinfix->qclass == dns_class::CLASS_ALL)
        qinfix->qclass = dns_class::CLASS_IN;

    if (qinfix->qtype == dns_type::TYPE_ALL)
        qinfix->qtype = dns_type::TYPE_A;

    if (qinfix->qclass != dns_class::CLASS_IN)
        throw std::runtime_error("unsupported DNS query, class != INTERNET or ALL");

    return _nested_resolve_zone(qname.to_string());
}

std::optional<resolver::zone_it_t> resolver::_get_zone_it(const std::string& name)
{
    std::shared_lock lock(_zone_storage_mutex);

    auto it = _zone_storage.find(name);

    return it != _zone_storage.end() ? std::make_optional(it) : std::nullopt;
}

resolver::zone_t resolver::_nested_resolve_zone(const std::string& name)
{
    auto rr_list_it = _get_zone_it(name);

    if (rr_list_it.has_value())
    {
        auto& [current_rr_list_mutex, current_rr_list] = rr_list_it.value()->second;
        current_rr_list_mutex.lock_shared();
        if (!current_rr_list.empty())
        {
            auto& [current_rr_list_mutex, current_rr_list] = rr_list_it.value()->second;
            if (std::ranges::any_of(current_rr_list, &record::is_expired))
            {
                current_rr_list_mutex.unlock_shared();
                std::unique_lock rr_list_lock{ current_rr_list_mutex };
                // erase the expired rr
                std::erase_if(current_rr_list, [](const record& r) { return r.is_expired(); });

                if (current_rr_list.empty())
                {
                    // list is empty due to erasing, just do nesting
                    rr_list_lock.unlock();
                    return _nested_resolve_zone(name);
                }
            }
            else
            {
                current_rr_list_mutex.unlock_shared();
            }

            return { std::shared_lock{ current_rr_list_mutex }, rr_list_it.value() };
        }
        else
        {
            current_rr_list_mutex.unlock_shared();
        }
    }
    else
    {
        // this domain is not cached, do nested query
        if (name == ".")
        {
            assert(0 && "_zone_storage have no soa record for root zone");
        }

        auto parent_zone_it = _nested_resolve_zone(name.substr(name.find('.') + 1));
        auto& [parent_zone_rr_list_mutex, parent_zone_rr_list] = parent_zone_it.second->second;
        auto parent_zone_rr_list_soa_view =
            std::views::filter(parent_zone_rr_list, [](const record& r) {
                return r.type() == dns_type::TYPE_SOA;
            });

        for (const auto& v : parent_zone_rr_list_soa_view)
        {
            auto parent_soa_server_rr_list_it = _get_zone_it(v.name());
            if (!parent_soa_server_rr_list_it.has_value())
                assert(0 && "a SOA record have no matched A or AAAA record for server");

            auto& [parent_soa_server_rr_list_mutex, parent_soa_server_rr_list] =
                parent_soa_server_rr_list_it.value()->second;

            std::shared_lock parent_soa_server_rr_list_lock{ parent_soa_server_rr_list_mutex };

            auto parent_soa_server_a_record_list =
                std::views::filter(parent_soa_server_rr_list, [](const record& r) {
                    return r.type() == dns_type::TYPE_A;
                });

            auto parent_soa_server_aaaa_record_list =
                std::views::filter(parent_soa_server_rr_list, [](const record& r) {
                    return r.type() == dns_type::TYPE_AAAA;
                });

            if (!parent_soa_server_aaaa_record_list.empty())
            {
                // TODO some dns query to get current zone SOA and A and AAAA
                //
                if (1 /*succeed*/)
                    break;
            }
            if (!parent_soa_server_a_record_list.empty())
            {
                // TODO some dns query to get current zone SOA and A and AAAA
                //
                if (1 /*succeed*/)
                    break;
            }
        }
        // we now should have SOA and A/AAA on _zone_storage, so just do resolve again
        // should be free about lock here
        return _nested_resolve_zone(name);
    }
}