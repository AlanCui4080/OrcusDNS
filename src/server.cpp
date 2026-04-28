#include <cstdint>
#include <cstdlib>
#include <mutex>
#include <spdlog/spdlog.h>
#include <stdexcept>

#include "config.hpp"
#include "resolver.hpp"
#include "server.hpp"
#include <stop_token>

using namespace orcusdns;

server::server(config& config)
    : _config(config)
    , _io_semaphore(1)
    , _work_guard(_io_context.get_executor())
    , _endpoint(protocol_constructor(), config.get<uint64_t>("server.port"))
    , _socket(_io_context, _endpoint)
    , _peer_avail_semaphore(0)
    , _peer_list(_max_concurrency)
{
    _socket.set_option(asio::ip::v6_only{ false });
    
    _peer_enlarge(_reserved_concurrency);
}

server::~server()
{
    _work_guard.reset();
    for (auto& v : _worker_thread_pool)
    {
        v.join();
    }
    peer_t peer;
    while (_peer_list.pop(peer))
    {
        delete[] peer.buffer;
        delete peer.endpoint;
    }
}

void server::_peer_enlarge(size_t size)
{
    peer_t new_buffer;
    for (size_t i = 0; i < size; i++)
    {
        new_buffer.buffer   = new uint8_t[](_buffer_size);
        new_buffer.endpoint = new endpoint_t;
        if (!_peer_list.push(new_buffer))
        {
            delete[] new_buffer.buffer;
            delete new_buffer.endpoint;
            return;
        }
    }
}

server::peer_t server::_peer_get()
{
    peer_t buffer;

    if (_peer_list.pop(buffer))
        return buffer;

    _peer_enlarge(_reserved_concurrency);

    if (_peer_list.pop(buffer))
        return buffer;

    _peer_avail_semaphore.acquire();

    if (!_peer_list.pop(buffer))
        throw std::runtime_error("_peer_list is exhausted");

    return buffer;
}

[[noreturn]] void server::serve()
{
    spdlog::info("server::serve: got overall server lock");

    for (size_t i = 0; i < _thread_num; i++)
    {
        _worker_thread_pool.emplace_back([this]() { _io_context.run(); });
    }
    spdlog::info("server::serve: _worker_thread_pool size: {} threads", _worker_thread_pool.size());

    while (true)
    {
        _io_semaphore.acquire();

        peer_t peer = _peer_get();
        _socket.async_receive_from(
            asio::buffer(peer.buffer, _buffer_size),
            *peer.endpoint,
            [this, peer](error_code_t error, std::size_t len) {
                // this completion_token is executed by worker thread
                // let the io thread to issue next transaction
                _io_semaphore.release();

                auto udp_quresolverery = resolver{ _config };
                udp_quresolverery.resolve(peer.buffer, len);

                _peer_list.push(peer);
                _peer_avail_semaphore.release();
                // spdlog::info(
                //     "connection from {}:{}",
                //     peer.endpoint->address().to_string(),
                //     peer.endpoint->port()
                // );
            }
        );
    }
}