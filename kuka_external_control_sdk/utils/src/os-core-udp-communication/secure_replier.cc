// Copyright 2023 KUKA Deutschland GmbH
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#include "kuka/external-control-sdk/utils/os-core-udp-communication/secure_replier.h"

#if defined(__APPLE__)
// macOS has no epoll. kqueue covers everything this class asks for: EVFILT_READ for readability,
// EV_CLEAR for the edge-triggered delivery EPOLLET requests, and udata to carry the same socket
// pointer epoll_event::data.ptr did.
#include <sys/event.h>
#include <sys/time.h>
#else
#include <sys/epoll.h>
#endif
#include <unistd.h>

#include <cstring>

namespace os::core::udp::communication
{

SecureReplier::SecureReplier(
  const std::string & certificate_path, const std::string & private_key_path,
  const SocketAddress & local_address)
: Replier(local_address),
  server_socket_(SecureSocket::Mode::server, certificate_path, private_key_path)
{
  memset(server_buffer_, 0, kMaxBufferSize);
}

SecureReplier::~SecureReplier()
{
  thread_active_flag_.store(false);
  if (server_thread_ != nullptr && server_thread_->joinable())
  {
    server_thread_->join();
  }
}

SecureReplier::ErrorCode SecureReplier::Setup()
{
  if (server_socket_.IsActive())
  {
    return SecureReplier::ErrorCode::kAlreadyActive;
  }

#if defined(__APPLE__)
  epoll_fd_ = kqueue();
#else
  epoll_fd_ = epoll_create(1);
#endif
  if (epoll_fd_ < 0)
  {
    return SecureReplier::ErrorCode::kError;
  }

  int result = server_socket_.Map(0);
  if (result < 0)
  {
    return SecureReplier::ErrorCode::kSocketError;
  }
  result = server_socket_.SetReuseAddress();
  if (result < 0)
  {
    return SecureReplier::ErrorCode::kSocketError;
  }

  result = server_socket_.SetReceiveTimeout(std::chrono::microseconds{1000});
  if (result < 0)
  {
    return SecureReplier::ErrorCode::kSocketError;
  }

  result = server_socket_.Bind(local_address_);
  if (result < 0)
  {
    return SecureReplier::ErrorCode::kSocketError;
  }

  result = server_socket_.DoHandshake();
  if (result < 0)
  {
    return SecureReplier::ErrorCode::kSecureLayerError;
  }

  thread_active_flag_.store(true);
  server_thread_ = std::make_unique<std::thread>(&SecureReplier::Serve, this);
  return SecureReplier::ErrorCode::kSuccess;
}

void SecureReplier::Reset()
{
  active_request_ = false;
  last_request_size_ = 0;
}

SecureReplier::ErrorCode SecureReplier::ReceiveRequest()
{
  return ReceiveRequestOrTimeout(std::chrono::microseconds(0));
}

SecureReplier::ErrorCode SecureReplier::ReceiveRequestOrTimeout(
  std::chrono::microseconds recv_timeout)
{
  if (active_request_)
  {
    return SecureReplier::ErrorCode::kError;
  }
  while (true)
  {
    last_active_socket_ = nullptr;
#if defined(__APPLE__)
    // kevent() takes a timespec where epoll_wait() takes milliseconds, and a null pointer where
    // epoll_wait() takes -1, so a zero recv_timeout still means "wait indefinitely".
    struct kevent event;
    struct timespec ts;
    const bool blocking = (recv_timeout.count() == 0);
    if (!blocking)
    {
      const long long us = recv_timeout.count();
      ts.tv_sec = static_cast<time_t>(us / 1000000);
      ts.tv_nsec = static_cast<long>((us % 1000000) * 1000);
    }
    int result = kevent(epoll_fd_, nullptr, 0, &event, 1, blocking ? nullptr : &ts);
#else
    struct epoll_event event;
    int result = epoll_wait(
      epoll_fd_, &event, 1, ((recv_timeout.count() == 0) ? -1 : recv_timeout.count() / 1000));
#endif
    if (result == 0)
    {
      return Replier::ErrorCode::kTimeout;
    }
    else if (result < 0)
    {
      return Replier::ErrorCode::kError;
    }
    else
    {
#if defined(__APPLE__)
      last_active_socket_ = reinterpret_cast<SecureSocket *>(event.udata);
#else
      last_active_socket_ = reinterpret_cast<SecureSocket *>(event.data.ptr);
#endif
      auto recv_bytes = last_active_socket_->Receive(server_buffer_, kMaxBufferSize);
      if (recv_bytes >= 0)
      {
        last_request_size_ = recv_bytes;
        active_request_ = true;
        return Replier::ErrorCode::kSuccess;
      }
      else if (recv_bytes == Replier::ErrorCode::kTimeout)
      {
        return Replier::ErrorCode::kTimeout;
      }
      else if (recv_bytes == Replier::ErrorCode::kClosed)
      {
        // auto r = epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, last_active_socket_->GetSocketFd(),
        // nullptr);
        continue;
      }
      else
      {
        return Replier::ErrorCode::kSocketError;
      }
    }
  }
}

SecureReplier::ErrorCode SecureReplier::SendReply(uint8_t * reply_msg_data, size_t reply_msg_size)
{
  if (!active_request_)
  {
    return SecureReplier::ErrorCode::kError;
  }
  int ret = last_active_socket_->Send(reply_msg_data, reply_msg_size);
  if (ret > 0)
  {
    active_request_ = false;
    return Replier::ErrorCode::kSuccess;
  }
  else
  {
    return Replier::ErrorCode::kSocketError;
  }
}

void SecureReplier::Serve()
{
  while (thread_active_flag_.load(std::memory_order_relaxed))
  {
    auto accepted_socket = server_socket_.Accept();

    if (accepted_socket)
    {
#if defined(__APPLE__)
      struct kevent event;
      EV_SET(
        &event, accepted_socket->GetSocketFd(), EVFILT_READ, EV_ADD | EV_CLEAR, 0, 0,
        accepted_socket.get());
      auto r = kevent(epoll_fd_, &event, 1, nullptr, 0, nullptr);
#else
      struct epoll_event event;
      event.data.ptr = accepted_socket.get();
      event.events = EPOLLIN | EPOLLET;
      auto r = epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, accepted_socket->GetSocketFd(), &event);
#endif
      if (r < 0)
      {
        continue;
      }
      std::lock_guard<std::mutex> lck(mutex_);
      accepted_connections_.emplace_back(std::move(accepted_socket));
    }
    else
    {
      if (
        server_socket_.GetLastSocketError().first == ErrorCode::kSocketError &&
        server_socket_.GetLastSocketError().second == EAGAIN)
      {
        continue;
      }
      else
      {
        if (server_error_callback_ != nullptr)
        {
          if (server_error_callback_(*this))
          {
            Terminate();
          }
        }
      }
    }
  }
}

}  // namespace os::core::udp::communication
