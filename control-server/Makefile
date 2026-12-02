CXX ?= g++
CXXFLAGS := -std=c++17 -O2 -Wall -Wextra -Werror -pthread \
	-D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now
SAN_FLAGS := -std=c++17 -O1 -g -Wall -Wextra -Werror -pthread \
	-fsanitize=address,undefined -fno-omit-frame-pointer \
	-fno-sanitize-recover=all
LDLIBS := -lsqlite3 -lcrypto -lpthread

BIN := gcm-control
TEST_BIN := test_store_asan
SRCS := src/main.cpp src/store.cpp src/http_session.cpp
OBJS := $(SRCS:.cpp=.o)
SAN_OBJS := $(SRCS:.cpp=.asan.o)

.PHONY: all clean test asan-bin

all: $(BIN)

$(BIN): $(OBJS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

src/%.o: src/%.cpp src/store.hpp src/http_session.hpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

src/%.asan.o: src/%.cpp src/store.hpp src/http_session.hpp
	$(CXX) $(SAN_FLAGS) -c -o $@ $<

asan-bin: $(BIN)-asan

$(BIN)-asan: $(SAN_OBJS)
	$(CXX) $(SAN_FLAGS) -o $@ $^ $(LDLIBS)

$(TEST_BIN): tests/test_store_asan.cpp src/store.asan.o
	$(CXX) $(SAN_FLAGS) -Isrc -o $@ $^ $(LDLIBS)

test: $(TEST_BIN) asan-bin
	./$(TEST_BIN)

clean:
	rm -f $(OBJS) $(SAN_OBJS) $(BIN) $(BIN)-asan $(TEST_BIN)
