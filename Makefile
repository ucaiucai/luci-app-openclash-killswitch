# Copyright (C) 2026 OpenClash Kill Switch Contributors
# Licensed under the Apache License, Version 2.0

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-openclash-killswitch
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=Apache-2.0
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=OpenClash Kill Switch Contributors

LUCI_NAME:=luci-app-openclash-killswitch
LUCI_TYPE:=app
LUCI_BASENAME:=openclash-killswitch
LUCI_TITLE:=LuCI support for OpenClash Fail-Closed Kill Switch
LUCI_DESCRIPTION:=Production-grade two-layer Fail-Closed anti-leak Kill Switch for OpenWrt and OpenClash (supports fw4/nftables, fw3/iptables, bypass router audit, and multi-device policies).
LUCI_DEPENDS:=+luci-base +rpcd +curl +jq +ca-bundle +ip-full +conntrack
LUCI_PKGARCH:=all

define Package/$(PKG_NAME)/conffiles
/etc/config/openclash-killswitch
/etc/openclash-killswitch/custom_presets.json
endef

define Package/$(PKG_NAME)/preinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ] && [ -f /etc/config/openclash-killswitch ]; then
	mkdir -p /etc/openclash-killswitch/backups
	cp -f /etc/config/openclash-killswitch /etc/openclash-killswitch/backups/pre_upgrade.uci 2>/dev/null || true
fi
exit 0
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	if [ -x /etc/uci-defaults/99-openclash-killswitch ]; then
		/etc/uci-defaults/99-openclash-killswitch && rm -f /etc/uci-defaults/99-openclash-killswitch
	fi
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true
fi
exit 0
endef

define Package/$(PKG_NAME)/prerm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	echo "WARNING: 正在卸载 luci-app-openclash-killswitch，卸载后受保护终端的防直连保护将被解除！" >&2
	if [ -x /etc/init.d/openclash-killswitch ]; then
		/etc/init.d/openclash-killswitch disable 2>/dev/null || true
		/etc/init.d/openclash-killswitch stop 2>/dev/null || true
	fi
	if [ -x /usr/bin/openclash-killswitch ]; then
		/usr/bin/openclash-killswitch teardown --confirm-unprotected >/dev/null 2>&1 || true
	fi
fi
exit 0
endef

define Package/$(PKG_NAME)/postrm
#!/bin/sh
if [ -z "$${IPKG_INSTROOT}" ]; then
	rm -f /usr/share/nftables.d/ruleset-post/99-openclash-killswitch.nft 2>/dev/null || true
	rm -rf /var/etc/openclash-killswitch /tmp/openclash-killswitch 2>/dev/null || true
	if command -v uci >/dev/null 2>&1; then
		uci -q delete firewall.openclash_killswitch 2>/dev/null || true
		uci -q commit firewall 2>/dev/null || true
	fi
	rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache 2>/dev/null || true
	/etc/init.d/rpcd reload 2>/dev/null || true
fi
exit 0
endef

# Support both LuCI feed build (`luci.mk`) and standalone OpenWrt SDK build (`package.mk`)
ifneq ($(wildcard $(TOPDIR)/feeds/luci/luci.mk),)
include $(TOPDIR)/feeds/luci/luci.mk
else ifneq ($(wildcard ../../luci.mk),)
include ../../luci.mk
else
include $(INCLUDE_DIR)/package.mk

define Package/$(PKG_NAME)
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=$(LUCI_TITLE)
  DEPENDS:=$(LUCI_DEPENDS)
  PKGARCH:=all
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/www
	$(CP) ./htdocs/* $(1)/www/
	$(INSTALL_DIR) $(1)/
	$(CP) ./root/* $(1)/
	chmod 0600 $(1)/etc/config/openclash-killswitch
	chmod 0755 $(1)/etc/init.d/openclash-killswitch
	chmod 0755 $(1)/etc/hotplug.d/iface/15-openclash-killswitch
	chmod 0755 $(1)/etc/uci-defaults/99-openclash-killswitch
	chmod 0755 $(1)/usr/bin/openclash-killswitch
	chmod 0755 $(1)/usr/libexec/rpcd/openclash-killswitch
	chmod 0755 $(1)/usr/lib/openclash-killswitch/*.sh
	chmod 0755 $(1)/usr/share/openclash-killswitch/firewall.include
endef

$(eval $(call BuildPackage,$(PKG_NAME)))
endif

# call BuildPackage - OpenWrt buildroot signature
