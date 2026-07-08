# Hotbox Makefile
# Produces a .deb or .rpm package from hotbox.sh.
# Version is derived from git: YYYYMMDD.HHMMSS of the HEAD commit (UTC).
#
# Targets:
#   make deb   — build a Debian/Ubuntu .deb package in ./dist/
#   make rpm   — build an RPM package in ./dist/ (requires rpm-build)
#   make clean — remove ./dist/

.PHONY: all deb rpm clean

HOTBOX_NAME   := hotbox
DEST_BIN      := /usr/local/sbin/hotbox
DEST_REMOTE   := /usr/local/sbin/hotbox-remote
DIST_DIR      := dist

# Date-based version from git commit timestamp (UTC, no dots/dashes)
PKG_VERSION   := $(shell git log -1 --format='%cd' --date='format-local:%Y%m%d.%H%M%S' 2>/dev/null || date -u '+%Y%m%d.%H%M%S')
PKG_RELEASE   := 1
PKG_ARCH      := noarch

DEB_PKG       := $(DIST_DIR)/$(HOTBOX_NAME)_$(PKG_VERSION)_all.deb
RPM_PKG       := $(DIST_DIR)/$(HOTBOX_NAME)-$(PKG_VERSION)-$(PKG_RELEASE).noarch.rpm

all: deb

$(DIST_DIR):
	mkdir -p $(DIST_DIR)

# --- .deb ---
deb: $(DEB_PKG)

$(DEB_PKG): hotbox.sh hotbox-remote.sh | $(DIST_DIR)
	@echo "Building .deb package version $(PKG_VERSION)..."
	$(eval STAGING := $(shell mktemp -d))
	mkdir -p "$(STAGING)/DEBIAN"
	mkdir -p "$(STAGING)/usr/local/sbin"
	install -m 0755 hotbox.sh "$(STAGING)$(DEST_BIN)"
	install -m 0755 hotbox-remote.sh "$(STAGING)$(DEST_REMOTE)"
	@printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Martian1337\nDepends: bash (>= 4.0), iproute2\nSection: admin\nPriority: optional\nDescription: Hotbox Linux server hardening framework\n A single-script hardening tool: firewall, SSH, fail2ban, kernel sysctl,\n WireGuard, Suricata IDS, ModSecurity WAF, 2FA, sudo hardening, and more.\n' \
		"$(HOTBOX_NAME)" "$(PKG_VERSION)" > "$(STAGING)/DEBIAN/control"
	dpkg-deb --build "$(STAGING)" "$(DEB_PKG)"
	rm -rf "$(STAGING)"
	@echo "Built: $(DEB_PKG)"

# --- .rpm ---
rpm: $(RPM_PKG)

$(RPM_PKG): hotbox.sh hotbox-remote.sh | $(DIST_DIR)
	@command -v rpmbuild >/dev/null 2>&1 || { echo "Error: rpmbuild not found (install rpm-build)"; exit 1; }
	@echo "Building .rpm package version $(PKG_VERSION)..."
	$(eval RPMROOT := $(shell mktemp -d))
	mkdir -p "$(RPMROOT)/SPECS" "$(RPMROOT)/SOURCES"
	mkdir -p "$(RPMROOT)/BUILD" "$(RPMROOT)/RPMS" "$(RPMROOT)/SRPMS"
	# Stage sources
	mkdir -p "$(RPMROOT)/SOURCES/$(HOTBOX_NAME)-$(PKG_VERSION)"
	install -m 0755 hotbox.sh "$(RPMROOT)/SOURCES/$(HOTBOX_NAME)-$(PKG_VERSION)/hotbox"
	install -m 0755 hotbox-remote.sh "$(RPMROOT)/SOURCES/$(HOTBOX_NAME)-$(PKG_VERSION)/hotbox-remote"
	tar -czf "$(RPMROOT)/SOURCES/$(HOTBOX_NAME)-$(PKG_VERSION).tar.gz" \
		-C "$(RPMROOT)/SOURCES" "$(HOTBOX_NAME)-$(PKG_VERSION)"
	@printf '%%define _topdir %s\n%%define name %s\n%%define version %s\n%%define release %s\n\nName:    %%{name}\nVersion: %%{version}\nRelease: %%{release}\nSummary: Hotbox Linux server hardening framework\nLicense: MIT\nSource0: %%{name}-%%{version}.tar.gz\nBuildArch: noarch\nRequires: bash >= 4.0, iproute\n\n%%description\nA single-script hardening tool: firewall, SSH, fail2ban, kernel sysctl,\nWireGuard, Suricata IDS, ModSecurity WAF, 2FA, sudo hardening, and more.\n\n%%prep\n%%setup -q\n\n%%install\ninstall -Dm0755 hotbox %%{buildroot}%s\ninstall -Dm0755 hotbox-remote %%{buildroot}%s\n\n%%files\n%s\n%s\n' \
		"$(RPMROOT)" "$(HOTBOX_NAME)" "$(PKG_VERSION)" "$(PKG_RELEASE)" \
		"$(DEST_BIN)" "$(DEST_REMOTE)" \
		"$(DEST_BIN)" "$(DEST_REMOTE)" \
		> "$(RPMROOT)/SPECS/hotbox.spec"
	rpmbuild --define "_topdir $(RPMROOT)" -bb "$(RPMROOT)/SPECS/hotbox.spec"
	find "$(RPMROOT)/RPMS" -name "*.rpm" -exec cp {} "$(DIST_DIR)/" \;
	rm -rf "$(RPMROOT)"
	@echo "Built: $(RPM_PKG)"

# --- clean ---
clean:
	rm -rf $(DIST_DIR)
