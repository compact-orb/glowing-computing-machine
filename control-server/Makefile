CXX ?= g++
CPPFLAGS ?=
CXXFLAGS ?= -O2 -Wall -Wextra -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now
WERROR ?= 0
BASE_CXXFLAGS := -std=c++17 -pthread
ifneq ($(WERROR),0)
BASE_CXXFLAGS += -Werror
endif
SAN_FLAGS := -std=c++17 -O1 -g -Wall -Wextra -Werror -pthread \
	-fsanitize=address,undefined -fno-omit-frame-pointer \
	-fno-sanitize-recover=all
LDLIBS := -lsqlite3 -lcrypto -lpthread

BIN := gcm-control
TEST_BIN := test_store_asan
UNIT_BIN := test_store
SSE_TEST_BIN := test_sse_hub_asan
SSE_UNIT_BIN := test_sse_hub
RL_TEST_BIN := test_rate_limiter_asan
RL_UNIT_BIN := test_rate_limiter
PARSE_TEST_BIN := test_http_parsing_asan
PARSE_UNIT_BIN := test_http_parsing
CLI_TEST_BIN := test_cli_config_asan
CLI_UNIT_BIN := test_cli_config
RUNTIME_TEST_BIN := test_daemon_runtime_asan
RUNTIME_UNIT_BIN := test_daemon_runtime
CORE_SRCS := src/crypto.cpp src/validators.cpp src/json_codec.cpp src/store.cpp
CORE_OBJS := $(CORE_SRCS:.cpp=.o)
CORE_SAN_OBJS := $(CORE_SRCS:.cpp=.asan.o)
SRCS := src/main.cpp $(CORE_SRCS) src/server_config.cpp src/cli_config.cpp \
	src/http_parsing.cpp src/sse_hub.cpp src/http_session.cpp \
	src/daemon_runtime.cpp
HEADERS := src/crypto.hpp src/validators.hpp src/json_codec.hpp src/store.hpp \
	src/server_config.hpp src/cli_config.hpp src/http_parsing.hpp \
	src/sse_hub.hpp src/http_session.hpp src/rate_limiter.hpp \
	src/daemon_runtime.hpp
OBJS := $(SRCS:.cpp=.o)
SAN_OBJS := $(SRCS:.cpp=.asan.o)

.PHONY: all asan-bin clean test test-unit

all: $(BIN)

$(BIN): $(OBJS)
	$(CXX) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

src/%.o: src/%.cpp $(HEADERS)
	$(CXX) $(CPPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) -c -o $@ $<

src/%.asan.o: src/%.cpp $(HEADERS)
	$(CXX) $(CPPFLAGS) $(SAN_FLAGS) -c -o $@ $<

asan-bin: $(BIN)-asan

$(BIN)-asan: $(SAN_OBJS)
	$(CXX) $(SAN_FLAGS) -o $@ $^ $(LDLIBS)

$(TEST_BIN): tests/test_store_asan.cpp $(CORE_SAN_OBJS)
	$(CXX) $(CPPFLAGS) $(SAN_FLAGS) -Isrc -o $@ $^ $(LDLIBS)

$(UNIT_BIN): tests/test_store_asan.cpp $(CORE_OBJS)
	$(CXX) $(CPPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -Isrc \
		-o $@ $^ $(LDLIBS)

$(SSE_TEST_BIN): tests/test_sse_hub_asan.cpp $(CORE_SAN_OBJS) \
	src/server_config.asan.o src/http_parsing.asan.o src/sse_hub.asan.o \
	src/http_session.asan.o
	$(CXX) $(CPPFLAGS) $(SAN_FLAGS) -Isrc -o $@ $^ $(LDLIBS)

$(SSE_UNIT_BIN): tests/test_sse_hub_asan.cpp $(CORE_OBJS) \
	src/server_config.o src/http_parsing.o src/sse_hub.o \
	src/http_session.o
	$(CXX) $(CPPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -Isrc \
		-o $@ $^ $(LDLIBS)

$(RL_TEST_BIN): tests/test_rate_limiter_asan.cpp src/rate_limiter.hpp
	$(CXX) $(CPPFLAGS) $(SAN_FLAGS) -Isrc -o $@ tests/test_rate_limiter_asan.cpp

$(RL_UNIT_BIN): tests/test_rate_limiter_asan.cpp src/rate_limiter.hpp
	$(CXX) $(CPPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -Isrc \
		-o $@ tests/test_rate_limiter_asan.cpp

$(PARSE_TEST_BIN): tests/test_http_parsing_asan.cpp $(CORE_SAN_OBJS) \
	src/http_parsing.asan.o src/server_config.asan.o
	$(CXX) $(CPPFLAGS) $(SAN_FLAGS) -Isrc -o $@ $^ $(LDLIBS)

$(PARSE_UNIT_BIN): tests/test_http_parsing_asan.cpp $(CORE_OBJS) \
	src/http_parsing.o src/server_config.o
	$(CXX) $(CPPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -Isrc \
		-o $@ $^ $(LDLIBS)

$(CLI_TEST_BIN): tests/test_cli_config_asan.cpp $(CORE_SAN_OBJS) \
	src/server_config.asan.o src/cli_config.asan.o
	$(CXX) $(CPPFLAGS) $(SAN_FLAGS) -Isrc -o $@ $^ $(LDLIBS)

$(CLI_UNIT_BIN): tests/test_cli_config_asan.cpp $(CORE_OBJS) \
	src/server_config.o src/cli_config.o
	$(CXX) $(CPPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -Isrc \
		-o $@ $^ $(LDLIBS)

$(RUNTIME_TEST_BIN): tests/test_daemon_runtime_asan.cpp $(CORE_SAN_OBJS) \
	src/server_config.asan.o src/cli_config.asan.o src/http_parsing.asan.o \
	src/sse_hub.asan.o src/http_session.asan.o src/daemon_runtime.asan.o
	$(CXX) $(CPPFLAGS) $(SAN_FLAGS) -Isrc -o $@ $^ $(LDLIBS)

$(RUNTIME_UNIT_BIN): tests/test_daemon_runtime_asan.cpp $(CORE_OBJS) \
	src/server_config.o src/cli_config.o src/http_parsing.o \
	src/sse_hub.o src/http_session.o src/daemon_runtime.o
	$(CXX) $(CPPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -Isrc \
		-o $@ $^ $(LDLIBS)

test: $(TEST_BIN) $(SSE_TEST_BIN) $(RL_TEST_BIN) $(PARSE_TEST_BIN) \
	$(CLI_TEST_BIN) $(RUNTIME_TEST_BIN) asan-bin
	./$(TEST_BIN)
	./$(SSE_TEST_BIN)
	./$(RL_TEST_BIN)
	./$(PARSE_TEST_BIN)
	./$(CLI_TEST_BIN)
	./$(RUNTIME_TEST_BIN)

test-unit: $(UNIT_BIN) $(SSE_UNIT_BIN) $(RL_UNIT_BIN) $(PARSE_UNIT_BIN) \
	$(CLI_UNIT_BIN) $(RUNTIME_UNIT_BIN)
	./$(UNIT_BIN)
	./$(SSE_UNIT_BIN)
	./$(RL_UNIT_BIN)
	./$(PARSE_UNIT_BIN)
	./$(CLI_UNIT_BIN)
	./$(RUNTIME_UNIT_BIN)

clean:
	rm -f $(OBJS) $(SAN_OBJS) $(BIN) $(BIN)-asan $(TEST_BIN) $(UNIT_BIN) \
		$(SSE_TEST_BIN) $(SSE_UNIT_BIN) $(RL_TEST_BIN) $(RL_UNIT_BIN) \
		$(PARSE_TEST_BIN) $(PARSE_UNIT_BIN) $(CLI_TEST_BIN) $(CLI_UNIT_BIN) \
		$(RUNTIME_TEST_BIN) $(RUNTIME_UNIT_BIN)
