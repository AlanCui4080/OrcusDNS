#include <boost/asio.hpp>
#include <exception>
#include <spdlog/spdlog.h>

#include "server.hpp"

int main()
{
    try
    {
        orcusdns::config config;
        orcusdns::server server{ config };
        server.serve();
    }
    catch (std::exception& e)
    {
        spdlog::critical("main got an exception, e.what():{}", e.what());
        std::terminate();
    }

    spdlog::critical("main loop exited, should not reach here");
    std::terminate();
}