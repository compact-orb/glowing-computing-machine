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
PARSE_LDLIBS := -lcrypto -lpthread
DEPFLAGS := -MMD -MP

BIN := gcm-control
VAL_TEST_BIN := test_validators_crypto_asan
VAL_UNIT_BIN := test_validators_crypto
STORE_LIFE_TEST_BIN := test_store_lifecycle_asan
STORE_LIFE_UNIT_BIN := test_store_lifecycle
STORE_AUTH_TEST_BIN := test_store_auth_asan
STORE_AUTH_UNIT_BIN := test_store_auth
STORE_DEV_TEST_BIN := test_store_devices_asan
STORE_DEV_UNIT_BIN := test_store_devices
SSE_TEST_BIN := test_sse_hub_asan
SSE_UNIT_BIN := test_sse_hub
HTTP_TEST_BIN := test_http_session_asan
HTTP_UNIT_BIN := test_http_session
ROUTER_TEST_BIN := test_http_router_asan
ROUTER_UNIT_BIN := test_http_router
RL_TEST_BIN := test_rate_limiter_asan
RL_UNIT_BIN := test_rate_limiter
PARSE_TEST_BIN := test_http_parsing_asan
PARSE_UNIT_BIN := test_http_parsing
CFG_TEST_BIN := test_server_config_asan
CFG_UNIT_BIN := test_server_config
CLI_TEST_BIN := test_cli_config_asan
CLI_UNIT_BIN := test_cli_config
RUNTIME_TEST_BIN := test_daemon_runtime_asan
RUNTIME_UNIT_BIN := test_daemon_runtime
VAL_SRCS := src/crypto.cpp src/validators.cpp
STORE_SRCS := src/store_lifecycle.cpp src/store_snapshots.cpp \
	src/store_auth.cpp src/store_devices.cpp src/store_policy.cpp
CORE_SRCS := $(VAL_SRCS) src/json_codec.cpp $(STORE_SRCS)
ROUTER_SRCS := $(CORE_SRCS) src/server_config.cpp src/http_parsing.cpp \
	src/sse_hub.cpp src/sse_upgrader.cpp src/http_router.cpp
SSE_SRCS := $(ROUTER_SRCS) src/http_session.cpp
PARSE_SRCS := $(VAL_SRCS) src/http_parsing.cpp
CLI_SRCS := $(CORE_SRCS) src/server_config.cpp src/cli_config.cpp
RUNTIME_SRCS := $(SSE_SRCS) src/cli_config.cpp src/daemon_runtime.cpp
SRCS := src/main.cpp $(RUNTIME_SRCS)
TEST_SRCS := tests/test_validators_crypto_asan.cpp \
	tests/test_store_lifecycle_asan.cpp tests/test_store_auth_asan.cpp \
	tests/test_store_devices_asan.cpp tests/test_sse_hub_asan.cpp \
	tests/test_http_session_asan.cpp tests/test_http_router_asan.cpp \
	tests/test_rate_limiter_asan.cpp tests/test_http_parsing_asan.cpp \
	tests/test_server_config_asan.cpp tests/test_cli_config_asan.cpp \
	tests/test_daemon_runtime_asan.cpp
OBJS := $(SRCS:.cpp=.o)
SAN_OBJS := $(SRCS:.cpp=.asan.o)
TEST_OBJS := $(TEST_SRCS:.cpp=.o)
TEST_SAN_OBJS := $(TEST_SRCS:.cpp=.asan.o)
DEPS := $(OBJS:.o=.d) $(SAN_OBJS:.o=.d) \
	$(TEST_OBJS:.o=.d) $(TEST_SAN_OBJS:.o=.d)

.PHONY: all asan-bin clean test test-unit

all: $(BIN)

$(BIN): $(OBJS)
	$(CXX) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

src/%.o: src/%.cpp
	$(CXX) $(CPPFLAGS) $(DEPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) -c -o $@ $<

src/%.asan.o: src/%.cpp
	$(CXX) $(CPPFLAGS) $(DEPFLAGS) $(SAN_FLAGS) -c -o $@ $<

tests/%.o: tests/%.cpp
	$(CXX) $(CPPFLAGS) $(DEPFLAGS) $(BASE_CXXFLAGS) $(CXXFLAGS) -Isrc -c -o $@ $<

tests/%.asan.o: tests/%.cpp
	$(CXX) $(CPPFLAGS) $(DEPFLAGS) $(SAN_FLAGS) -Isrc -c -o $@ $<

asan-bin: $(BIN)-asan

$(BIN)-asan: $(SAN_OBJS)
	$(CXX) $(SAN_FLAGS) -o $@ $^ $(LDLIBS)

define DEFINE_TEST_SUITE
$(1): $(3:.cpp=.asan.o) $(4:.cpp=.asan.o)
	$$(CXX) $$(SAN_FLAGS) -o $$@ $$^ $(5)

$(2): $(3:.cpp=.o) $(4:.cpp=.o)
	$$(CXX) $$(BASE_CXXFLAGS) $$(CXXFLAGS) $$(LDFLAGS) -o $$@ $$^ $(5)
endef

$(eval $(call DEFINE_TEST_SUITE,$(VAL_TEST_BIN),$(VAL_UNIT_BIN),tests/test_validators_crypto_asan.cpp,$(VAL_SRCS),$(PARSE_LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(STORE_LIFE_TEST_BIN),$(STORE_LIFE_UNIT_BIN),tests/test_store_lifecycle_asan.cpp,$(CORE_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(STORE_AUTH_TEST_BIN),$(STORE_AUTH_UNIT_BIN),tests/test_store_auth_asan.cpp,$(CORE_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(STORE_DEV_TEST_BIN),$(STORE_DEV_UNIT_BIN),tests/test_store_devices_asan.cpp,$(CORE_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(SSE_TEST_BIN),$(SSE_UNIT_BIN),tests/test_sse_hub_asan.cpp,$(SSE_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(HTTP_TEST_BIN),$(HTTP_UNIT_BIN),tests/test_http_session_asan.cpp,$(SSE_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(ROUTER_TEST_BIN),$(ROUTER_UNIT_BIN),tests/test_http_router_asan.cpp,$(ROUTER_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(RL_TEST_BIN),$(RL_UNIT_BIN),tests/test_rate_limiter_asan.cpp,,))
$(eval $(call DEFINE_TEST_SUITE,$(PARSE_TEST_BIN),$(PARSE_UNIT_BIN),tests/test_http_parsing_asan.cpp,$(PARSE_SRCS),$(PARSE_LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(CFG_TEST_BIN),$(CFG_UNIT_BIN),tests/test_server_config_asan.cpp,$(SSE_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(CLI_TEST_BIN),$(CLI_UNIT_BIN),tests/test_cli_config_asan.cpp,$(CLI_SRCS),$(LDLIBS)))
$(eval $(call DEFINE_TEST_SUITE,$(RUNTIME_TEST_BIN),$(RUNTIME_UNIT_BIN),tests/test_daemon_runtime_asan.cpp,$(RUNTIME_SRCS),$(LDLIBS)))

TEST_BINS := $(VAL_TEST_BIN) $(STORE_LIFE_TEST_BIN) $(STORE_AUTH_TEST_BIN) \
	$(STORE_DEV_TEST_BIN) $(SSE_TEST_BIN) $(HTTP_TEST_BIN) \
	$(ROUTER_TEST_BIN) $(RL_TEST_BIN) $(PARSE_TEST_BIN) $(CFG_TEST_BIN) \
	$(CLI_TEST_BIN) $(RUNTIME_TEST_BIN)
UNIT_BINS := $(VAL_UNIT_BIN) $(STORE_LIFE_UNIT_BIN) $(STORE_AUTH_UNIT_BIN) \
	$(STORE_DEV_UNIT_BIN) $(SSE_UNIT_BIN) $(HTTP_UNIT_BIN) \
	$(ROUTER_UNIT_BIN) $(RL_UNIT_BIN) $(PARSE_UNIT_BIN) $(CFG_UNIT_BIN) \
	$(CLI_UNIT_BIN) $(RUNTIME_UNIT_BIN)

test: $(TEST_BINS) asan-bin
	./$(VAL_TEST_BIN)
	./$(STORE_LIFE_TEST_BIN)
	./$(STORE_AUTH_TEST_BIN)
	./$(STORE_DEV_TEST_BIN)
	./$(SSE_TEST_BIN)
	./$(HTTP_TEST_BIN)
	./$(ROUTER_TEST_BIN)
	./$(RL_TEST_BIN)
	./$(PARSE_TEST_BIN)
	./$(CFG_TEST_BIN)
	./$(CLI_TEST_BIN)
	./$(RUNTIME_TEST_BIN)

test-unit: $(UNIT_BINS)
	./$(VAL_UNIT_BIN)
	./$(STORE_LIFE_UNIT_BIN)
	./$(STORE_AUTH_UNIT_BIN)
	./$(STORE_DEV_UNIT_BIN)
	./$(SSE_UNIT_BIN)
	./$(HTTP_UNIT_BIN)
	./$(ROUTER_UNIT_BIN)
	./$(RL_UNIT_BIN)
	./$(PARSE_UNIT_BIN)
	./$(CFG_UNIT_BIN)
	./$(CLI_UNIT_BIN)
	./$(RUNTIME_UNIT_BIN)

clean:
	rm -f $(OBJS) $(SAN_OBJS) $(TEST_OBJS) $(TEST_SAN_OBJS) $(DEPS) \
		$(BIN) $(BIN)-asan $(TEST_BINS) $(UNIT_BINS)

-include $(DEPS)
