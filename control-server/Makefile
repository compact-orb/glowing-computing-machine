AR ?= ar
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
DEPFLAGS := -MMD -MP

BIN := gcm-control
LIB_ARCHIVE := libgcm_control.a
LIB_SAN_ARCHIVE := libgcm_control_asan.a
RUNTIME_SRCS := \
	src/cli_config.cpp \
	src/crypto.cpp \
	src/daemon_runtime.cpp \
	src/http_parsing.cpp \
	src/http_router.cpp \
	src/http_session.cpp \
	src/json_codec.cpp \
	src/server_config.cpp \
	src/sse_hub.cpp \
	src/sse_upgrader.cpp \
	src/store_auth.cpp \
	src/store_devices.cpp \
	src/store_lifecycle.cpp \
	src/store_policy.cpp \
	src/store_snapshots.cpp \
	src/validators.cpp
SRCS := src/main.cpp $(RUNTIME_SRCS)
TEST_SRCS := $(sort $(wildcard tests/test_*_asan.cpp))
TEST_BINS := $(patsubst tests/%.cpp,%,$(TEST_SRCS))
UNIT_BINS := $(patsubst tests/%_asan.cpp,%,$(TEST_SRCS))
OBJS := $(SRCS:.cpp=.o)
SAN_OBJS := $(SRCS:.cpp=.asan.o)
RUNTIME_OBJS := $(RUNTIME_SRCS:.cpp=.o)
RUNTIME_SAN_OBJS := $(RUNTIME_SRCS:.cpp=.asan.o)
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

$(LIB_ARCHIVE): $(RUNTIME_OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(LIB_SAN_ARCHIVE): $(RUNTIME_SAN_OBJS)
	rm -f $@
	$(AR) rcs $@ $^

asan-bin: $(BIN)-asan

$(BIN)-asan: $(SAN_OBJS)
	$(CXX) $(SAN_FLAGS) -o $@ $^ $(LDLIBS)

$(TEST_BINS): test_%_asan: tests/test_%_asan.asan.o $(LIB_SAN_ARCHIVE)
	$(CXX) $(SAN_FLAGS) -o $@ $^ $(LDLIBS)

$(UNIT_BINS): test_%: tests/test_%_asan.o $(LIB_ARCHIVE)
	$(CXX) $(BASE_CXXFLAGS) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

TEST_RUN_TARGETS := $(addprefix run-,$(TEST_BINS))
UNIT_RUN_TARGETS := $(addprefix run-,$(UNIT_BINS))

.PHONY: $(TEST_RUN_TARGETS) $(UNIT_RUN_TARGETS)

$(TEST_RUN_TARGETS): run-%: %
	./$<

$(UNIT_RUN_TARGETS): run-%: %
	./$<

test: $(TEST_RUN_TARGETS) asan-bin

test-unit: $(UNIT_RUN_TARGETS)

clean:
	rm -f $(OBJS) $(SAN_OBJS) $(TEST_OBJS) $(TEST_SAN_OBJS) $(DEPS) \
		$(LIB_ARCHIVE) $(LIB_SAN_ARCHIVE) \
		$(BIN) $(BIN)-asan $(TEST_BINS) $(UNIT_BINS)

-include $(DEPS)
