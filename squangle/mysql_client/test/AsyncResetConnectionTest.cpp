/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 * All rights reserved.
 *
 * This source code is licensed under the BSD-style license found in the
 * LICENSE file in the root directory of this source tree.
 */

//
// Reset-before-close tests for pooled AsyncConnections
//
// With enableResetConnBeforeClose(), a pooled AsyncConnection sends
// COM_RESET_CONNECTION from its destructor and only goes back to the pool once
// the reset has succeeded. These tests cover what happens when the reset does
// not complete in time: the connection must be closed, not handed to the next
// borrower with the reset's reply still outstanding on the socket.
//
// That path runs below the InternalConnection abstraction the mocks implement
// (the reset is a real MySQL protocol operation on the connection's socket),
// so these tests use a real AsyncMysqlClient against a minimal in-process
// MySQL server on loopback instead. No MySQL instance is involved.
//

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "squangle/mysql_client/AsyncConnectionPool.h"
#include "squangle/mysql_client/AsyncMysqlClient.h"
#include "squangle/mysql_client/ClientPool.h"

namespace facebook::common::mysql_client::test {

namespace {

using namespace std::chrono_literals;

// Accepts any login and answers every command with OK, except that the reply
// to COM_RESET_CONNECTION is held back for `resetDelay`.
class FakeMysqlServer {
 public:
  explicit FakeMysqlServer(std::chrono::milliseconds resetDelay)
      : resetDelay_(resetDelay) {
    listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    CHECK_GE(listenFd_, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK_EQ(::bind(listenFd_, (sockaddr*)&addr, sizeof(addr)), 0);
    CHECK_EQ(::listen(listenFd_, 16), 0);
    socklen_t len = sizeof(addr);
    CHECK_EQ(::getsockname(listenFd_, (sockaddr*)&addr, &len), 0);
    port_ = ntohs(addr.sin_port);
    acceptThread_ = std::thread([this] { acceptLoop(); });
  }

  ~FakeMysqlServer() {
    {
      std::lock_guard<std::mutex> g(mutex_);
      stopping_ = true;
      for (int fd : connFds_) {
        ::shutdown(fd, SHUT_RDWR);
      }
    }
    stopCv_.notify_all();
    acceptThread_.join();
    for (auto& t : connThreads_) {
      t.join();
    }
    ::close(listenFd_);
  }

  int port() const {
    return port_;
  }
  int connectionsAccepted() const {
    return connectionsAccepted_.load();
  }
  int resetsReceived() const {
    return resetsReceived_.load();
  }

 private:
  static constexpr uint32_t kCaps = 0x00000001 /* LONG_PASSWORD */ |
      0x00000008 /* CONNECT_WITH_DB */ | 0x00000200 /* PROTOCOL_41 */ |
      0x00002000 /* TRANSACTIONS */ | 0x00008000 /* SECURE_CONNECTION */ |
      0x00080000 /* PLUGIN_AUTH */;
  static constexpr uint8_t kComQuit = 0x01;
  static constexpr uint8_t kComResetConnection = 0x1f;

  void acceptLoop() {
    while (true) {
      pollfd pfd{listenFd_, POLLIN, 0};
      int rc = ::poll(&pfd, 1, 50);
      std::lock_guard<std::mutex> g(mutex_);
      if (stopping_) {
        return;
      }
      if (rc <= 0) {
        continue;
      }
      int fd = ::accept(listenFd_, nullptr, nullptr);
      if (fd < 0) {
        continue;
      }
      ++connectionsAccepted_;
      connFds_.push_back(fd);
      connThreads_.emplace_back([this, fd] {
        serve(fd);
        ::close(fd);
      });
    }
  }

  static bool sendPacket(int fd, uint8_t seq, const std::string& payload) {
    std::string out;
    out.push_back(char(payload.size() & 0xff));
    out.push_back(char((payload.size() >> 8) & 0xff));
    out.push_back(char((payload.size() >> 16) & 0xff));
    out.push_back(char(seq));
    out += payload;
    return ::send(fd, out.data(), out.size(), MSG_NOSIGNAL) ==
        ssize_t(out.size());
  }

  static bool readExactly(int fd, char* buf, size_t n) {
    while (n > 0) {
      ssize_t got = ::recv(fd, buf, n, 0);
      if (got <= 0) {
        return false;
      }
      buf += got;
      n -= got;
    }
    return true;
  }

  static bool readPacket(int fd, uint8_t& seq, std::string& payload) {
    unsigned char hdr[4];
    if (!readExactly(fd, (char*)hdr, 4)) {
      return false;
    }
    size_t len = hdr[0] | (hdr[1] << 8) | (hdr[2] << 16);
    seq = hdr[3];
    payload.resize(len);
    return len == 0 || readExactly(fd, payload.data(), len);
  }

  static bool sendOk(int fd, uint8_t seq) {
    // OK, 0 affected rows, insert id 0, SERVER_STATUS_AUTOCOMMIT, 0 warnings
    return sendPacket(fd, seq, std::string("\x00\x00\x00\x02\x00\x00\x00", 7));
  }

  void serve(int fd) {
    const std::string salt = "abcdefghijklmnopqrst";
    std::string hs;
    hs.push_back('\x0a');
    hs += std::string("8.0.99-fake") + '\0';
    hs += std::string("\x01\x00\x00\x00", 4); // connection id
    hs += salt.substr(0, 8) + '\0';
    hs.push_back(char(kCaps & 0xff));
    hs.push_back(char((kCaps >> 8) & 0xff));
    hs.push_back('\x21'); // utf8_general_ci
    hs += std::string("\x02\x00", 2); // SERVER_STATUS_AUTOCOMMIT
    hs.push_back(char((kCaps >> 16) & 0xff));
    hs.push_back(char((kCaps >> 24) & 0xff));
    hs.push_back(char(21)); // auth plugin data length
    hs += std::string(10, '\0');
    hs += salt.substr(8) + '\0';
    hs += std::string("mysql_native_password") + '\0';
    uint8_t seq;
    std::string payload;
    if (!sendPacket(fd, 0, hs) || !readPacket(fd, seq, payload) ||
        !sendOk(fd, seq + 1)) {
      return;
    }

    while (readPacket(fd, seq, payload) && !payload.empty()) {
      uint8_t cmd = payload[0];
      if (cmd == kComQuit) {
        return;
      }
      if (cmd == kComResetConnection) {
        ++resetsReceived_;
        std::unique_lock<std::mutex> lock(mutex_);
        if (stopCv_.wait_for(lock, resetDelay_, [&] { return stopping_; })) {
          return;
        }
      }
      if (!sendOk(fd, seq + 1)) {
        return;
      }
    }
  }

  const std::chrono::milliseconds resetDelay_;
  int listenFd_{-1};
  int port_{0};
  std::atomic<int> connectionsAccepted_{0};
  std::atomic<int> resetsReceived_{0};
  std::mutex mutex_;
  std::condition_variable stopCv_;
  bool stopping_{false};
  std::vector<int> connFds_;
  std::vector<std::thread> connThreads_;
  std::thread acceptThread_;
};

class AsyncResetConnectionTest : public ::testing::Test {
 protected:
  // The server is declared first so that it outlives the client and pool.
  void start(std::chrono::milliseconds resetDelay) {
    server_ = std::make_unique<FakeMysqlServer>(resetDelay);
    client_ = AsyncMysqlClientFactory().makeClient();
    pool_ = AsyncConnectionPool::makePool(
        client_, PoolOptions().setIdleTimeout(std::chrono::seconds(10)));
  }

  void TearDown() override {
    pool_.reset();
    client_.reset();
    server_.reset();
  }

  std::unique_ptr<Connection> connect() {
    ConnectionOptions opts;
    opts.setTimeout(std::chrono::seconds(2));
    opts.setQueryTimeout(std::chrono::milliseconds(100));
    auto op = pool_->beginConnection(
        "127.0.0.1", server_->port(), "db", "user", "password");
    op->setConnectionOptions(opts);
    // setConnectionOptions() leaves this flag out; set it on the operation.
    op->enableResetConnBeforeClose();
    op->run().wait();
    EXPECT_TRUE(op->ok()) << op->mysql_error();
    return op->releaseConnection();
  }

  // Polls `cond` for up to two seconds.
  template <typename F>
  static bool eventually(F cond) {
    auto deadline = std::chrono::steady_clock::now() + 2s;
    while (!cond()) {
      if (std::chrono::steady_clock::now() > deadline) {
        return false;
      }
      std::this_thread::sleep_for(10ms);
    }
    return true;
  }

  std::unique_ptr<FakeMysqlServer> server_;
  std::shared_ptr<AsyncMysqlClient> client_;
  std::shared_ptr<AsyncConnectionPool> pool_;
};

} // namespace

// Control: a reset that completes in time returns the connection to the pool,
// and the next connect reuses it.
TEST_F(AsyncResetConnectionTest, CompletedResetReturnsConnectionToPool) {
  start(0ms);
  {
    auto conn = connect();
    ASSERT_TRUE(conn);
    conn->query("SELECT 1");
  }
  ASSERT_TRUE(eventually([&] { return pool_->getNumKey() == 1; }));
  EXPECT_EQ(server_->resetsReceived(), 1);

  auto conn = connect();
  ASSERT_TRUE(conn);
  EXPECT_EQ(server_->connectionsAccepted(), 1);
  EXPECT_EQ(pool_->stats()->numPoolHits(), 1);
}

// A reset that times out leaves the connection in an unknown state, with the
// reset's reply still to come. The connection must be closed rather than
// recycled, so the next connect opens a new one.
TEST_F(AsyncResetConnectionTest, TimedOutResetIsNotReturnedToPool) {
  start(std::chrono::milliseconds(5000));
  {
    auto conn = connect();
    ASSERT_TRUE(conn);
    conn->query("SELECT 1");
  }
  ASSERT_TRUE(eventually([&] { return server_->resetsReceived() == 1; }));
  // Well past the reset's 100ms timeout, while the server still sits on it.
  std::this_thread::sleep_for(500ms);
  EXPECT_EQ(pool_->getNumKey(), 0);

  auto conn = connect();
  ASSERT_TRUE(conn);
  EXPECT_EQ(server_->connectionsAccepted(), 2);
  EXPECT_EQ(pool_->stats()->numPoolHits(), 0);
}

} // namespace facebook::common::mysql_client::test
