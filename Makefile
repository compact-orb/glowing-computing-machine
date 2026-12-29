BINDIR ?= $(PREFIX)/bin
CONTROL_GROUP ?= gcm-control
DESTDIR ?=
LIBDIR ?= $(PREFIX)/lib/gcm
LOCALSTATEDIR ?= /var
NM_CONFDIR ?= $(SYSCONFDIR)/NetworkManager/conf.d
NM_DISPATCHERDIR ?= /usr/lib/NetworkManager/dispatcher.d
PREFIX ?= /usr/local
REQUIRE_ALL_TESTS ?= 0
SYSCONFDIR ?= /etc
SYSCTL_CONFDIR ?= $(SYSCONFDIR)/sysctl.d
SYSTEMD_RUNTIME_DIR ?= /run/systemd/system
SYSTEMD_UNITDIR ?= $(PREFIX)/lib/systemd/system
SYSUSERSDIR ?= /usr/lib/sysusers.d

AWK_LIBS := $(sort $(wildcard lib/*.awk))
SHELL_LIBS := $(sort $(wildcard lib/*.sh))
SHELL_TEST_EXCLUDES := \
	./tests/test_client_e2e_netns.sh \
	./tests/test_helpers.sh \
	./tests/test_stubs.sh
SHELL_TESTS := $(sort $(filter-out $(SHELL_TEST_EXCLUDES),\
	$(wildcard ./tests/test_*.sh ./tests/unit_*.sh)))
SYSTEMD_UNITS := $(sort $(wildcard \
	systemd/*.service systemd/*.path systemd/*.timer))

SHELL_TEST_TARGETS := $(addprefix run-shell-test/,$(SHELL_TESTS))

.PHONY: all android-tools android-zip check clean control-server install \
	install-reload lint test test-android-helper test-control-server \
	test-python test-shell uninstall $(SHELL_TEST_TARGETS)

all: control-server

android-tools:
	$(MAKE) -C android tools

android-zip:
	./android/pack_module.sh

control-server:
	$(MAKE) -C control-server all

check: lint test

clean:
	$(MAKE) -C control-server clean
	$(MAKE) -C android clean-host
	rm -rf dist

lint:
	./tests/lint.sh --require-tools

test: test-control-server test-android-helper test-shell test-python

test-android-helper:
	$(MAKE) -C android test-helper

test-control-server:
	$(MAKE) -C control-server test

# If /tmp is mounted noexec, set TMPDIR to an executable directory.
test-shell: $(SHELL_TEST_TARGETS)

ifneq ($(strip $(SHELL_TEST_TARGETS)),)
$(SHELL_TEST_TARGETS): run-shell-test/%:
	@set -eu; \
	t='$*'; \
	out="$$(mktemp)"; \
	trap 'rm -f "$$out"' EXIT; \
	rc=0; \
	env -u MAKEFLAGS -u MFLAGS -u MAKELEVEL "$$t" >"$$out" 2>&1 || rc=$$?; \
	if [ "$$rc" -eq 77 ]; then \
		if [ "$(REQUIRE_ALL_TESTS)" = "1" ]; then \
			{ \
				printf '%s\n' "$$t"; \
				cat "$$out"; \
				printf 'ERROR: test skipped (exit 77): %s\n' "$$t"; \
			} >&2; \
			exit 1; \
		fi; \
		printf '%s\n' "$$t"; \
		cat "$$out"; \
		printf 'SKIP (exit 77): %s\n' "$$t"; \
	elif [ "$$rc" -ne 0 ]; then \
		{ \
			printf 'FAIL (exit %s): %s\n' "$$rc" "$$t"; \
			cat "$$out"; \
		} >&2; \
		exit "$$rc"; \
	else \
		printf '%s\n' "$$t"; \
		cat "$$out"; \
	fi
endif

test-python: test-control-server
	python3 -m unittest discover -s tests -p "test_*.py" -v

install: control-server
	install -d -m 0755 "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(LIBDIR)" \
		"$(DESTDIR)$(SYSTEMD_UNITDIR)" "$(DESTDIR)$(SYSCTL_CONFDIR)" \
		"$(DESTDIR)$(NM_CONFDIR)" "$(DESTDIR)$(NM_DISPATCHERDIR)" \
		"$(DESTDIR)$(SYSUSERSDIR)" \
		"$(DESTDIR)$(SYSTEMD_UNITDIR)/systemd-resolved.service.d"
	install -d -m 0750 "$(DESTDIR)$(SYSCONFDIR)/gcm" \
		"$(DESTDIR)$(SYSCONFDIR)/gcm/apps.d" \
		"$(DESTDIR)$(SYSCONFDIR)/gcm/p2p" \
		"$(DESTDIR)$(SYSCONFDIR)/gcm-control"
	install -d -m 0700 "$(DESTDIR)$(LOCALSTATEDIR)/lib/gcm"
	set -e; tmp=""; trap '[ -z "$$tmp" ] || rm -f "$$tmp"' EXIT; \
		tmp="$$(mktemp "$(DESTDIR)$(BINDIR)/.gcm.tmp.XXXXXX")"; \
		sed 's|@LIBDIR@|$(LIBDIR)|g' bin/gcm >"$$tmp"; \
		chmod 0755 "$$tmp"; \
		mv -f "$$tmp" "$(DESTDIR)$(BINDIR)/gcm"; \
		tmp=""; trap - EXIT
	install -m 0755 control-server/gcm-control \
		"$(DESTDIR)$(BINDIR)/gcm-control"
	set -e; for f in $(SHELL_LIBS) $(AWK_LIBS); do \
		install -m 0644 "$$f" "$(DESTDIR)$(LIBDIR)/$${f##*/}"; \
	done
	set -e; tmp=""; trap '[ -z "$$tmp" ] || rm -f "$$tmp"' EXIT; \
		for u in $(SYSTEMD_UNITS); do \
			tmp="$$(mktemp "$(DESTDIR)$(SYSTEMD_UNITDIR)/.$${u##*/}.tmp.XXXXXX")"; \
			sed -e 's|@BINDIR@|$(BINDIR)|g' \
				-e 's|@CONTROL_GROUP@|$(CONTROL_GROUP)|g' \
				"$$u" >"$$tmp"; \
			chmod 0644 "$$tmp"; \
			mv -f "$$tmp" "$(DESTDIR)$(SYSTEMD_UNITDIR)/$${u##*/}"; \
			tmp=""; \
		done; \
		trap - EXIT
	install -m 0644 systemd/90-gcm.conf \
		"$(DESTDIR)$(SYSCTL_CONFDIR)/90-gcm.conf"
	install -m 0644 systemd/90-glowing-computing-machine.conf \
		"$(DESTDIR)$(NM_CONFDIR)/90-glowing-computing-machine.conf"
	install -m 0755 systemd/90-gcm-dispatcher.sh \
		"$(DESTDIR)$(NM_DISPATCHERDIR)/90-gcm"
	install -m 0644 systemd/gcm-control.sysusers \
		"$(DESTDIR)$(SYSUSERSDIR)/gcm-control.conf"
	install -m 0644 systemd/90-gcm-resolved.conf \
		"$(DESTDIR)$(SYSTEMD_UNITDIR)/systemd-resolved.service.d/90-gcm-resolved.conf"
	@if [ ! -e "$(DESTDIR)$(SYSCONFDIR)/gcm/config.env" ]; then \
		install -m 0640 examples/config.env.example \
			"$(DESTDIR)$(SYSCONFDIR)/gcm/config.env"; \
	fi
	@if [ ! -e "$(DESTDIR)$(SYSCONFDIR)/gcm/excludes.cidr" ]; then \
		install -m 0640 examples/excludes.cidr.example \
			"$(DESTDIR)$(SYSCONFDIR)/gcm/excludes.cidr"; \
	fi
	@if [ -z "$(DESTDIR)" ]; then \
		$(MAKE) install-reload; \
	fi

install-reload:
	@if command -v systemd-sysusers >/dev/null 2>&1; then \
		systemd-sysusers; \
	fi
	@if command -v sysctl >/dev/null 2>&1; then \
		sysctl --load "$(SYSCTL_CONFDIR)/90-gcm.conf"; \
	fi
	@if command -v nmcli >/dev/null 2>&1 && \
		nm_running="$$(nmcli -t -f RUNNING general 2>/dev/null)" && \
		[ "$$nm_running" = "running" ]; then \
		nmcli general reload; \
	fi
	@if [ -d "$(SYSTEMD_RUNTIME_DIR)" ] && \
		command -v systemctl >/dev/null 2>&1; then \
		systemctl daemon-reload; \
	fi

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/gcm" "$(DESTDIR)$(BINDIR)/gcm-control"
	rm -rf "$(DESTDIR)$(LIBDIR)"
	set -e; for u in $(SYSTEMD_UNITS); do \
		rm -f "$(DESTDIR)$(SYSTEMD_UNITDIR)/$${u##*/}"; \
	done
	rm -f "$(DESTDIR)$(SYSCTL_CONFDIR)/90-gcm.conf" \
		"$(DESTDIR)$(NM_CONFDIR)/90-glowing-computing-machine.conf" \
		"$(DESTDIR)$(NM_DISPATCHERDIR)/90-gcm" \
		"$(DESTDIR)$(SYSUSERSDIR)/gcm-control.conf" \
		"$(DESTDIR)$(SYSTEMD_UNITDIR)/systemd-resolved.service.d/90-gcm-resolved.conf"
