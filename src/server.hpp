#pragma once

#include <cstddef>
#include <cstdint>
#include <semaphore>
#include <thread>

#include <boost/asio.hpp>
#include <boost/asio/buffer.hpp>
#include <boost/lockfree/queue.hpp>

#include "config.hpp"
namespace orcusdns
{
    namespace asio = boost::asio;

    class server
    {
    public:
        static constexpr auto protocol_constructor = boost::asio::ip::udp::v6;

        template <typename T>
        using lockfreequeue_t = boost::lockfree::queue<T>;

        using socket_t   = asio::ip::udp::socket;
        using endpoint_t = asio::ip::udp::endpoint;

        using io_context_t = asio::io_context; // clang-format off
        using work_guard_t = asio::executor_work_guard<io_context_t::executor_type>; // clang-format on
        using error_code_t = boost::system::error_code;

        struct peer_t
        {
            uint8_t*    buffer;
            endpoint_t* endpoint;
        };

    private:
        std::mutex _mutex;

        config& _config;
        // clang-format off
        const uint64_t _thread_num = _config.get<uint64_t>("server.thread_num");
        const uint64_t _buffer_size = _config.get<uint64_t>("server.buffer_size");
        const uint64_t _reserved_concurrency = _config.get<uint64_t>("server.reserved_concurrency");
        const uint64_t _max_concurrency = _config.get<uint64_t>("server.max_concurrency");
        // clang-format on

        std::binary_semaphore _io_semaphore;
        io_context_t          _io_context;
        work_guard_t          _work_guard;
        endpoint_t            _endpoint;
        socket_t              _socket;

        std::counting_semaphore<> _peer_avail_semaphore;
        lockfreequeue_t<peer_t>   _peer_list;

        std::vector<std::jthread> _worker_thread_pool;

    private:
        void   _peer_enlarge(size_t size);
        peer_t _peer_get();

    public:
        server() = delete;
        server(config& config);
        ~server();

        [[noreturn]] void serve();
    };
} // namespace orcusdns