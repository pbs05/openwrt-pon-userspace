# SPDX-License-Identifier: GPL-2.0-only

include $(TOPDIR)/rules.mk

PKG_NAME:=airoha-pon-daemons
PKG_VERSION:=0.3.0
PKG_RELEASE:=5

PKG_SOURCE:=$(PKG_NAME)-$(PKG_VERSION)-vendor.tar.zst
PKG_SOURCE_URL:=https://raw.githubusercontent.com/Kikoch/openwrt-pon-userspace/fix-rust-include/airoha-pon-daemons/
PKG_HASH:=50c1c10515f5f90b2895fbb901736c6dd5308208319e3c0a6c53eeede54cd49e
PKG_URL:=https://github.com/pbs05/openwrt-pon-userspace/tree/main/airoha-pon-daemons

PKG_LICENSE:=GPL-2.0-only
PKG_LICENSE_FILES:=LICENSE
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/rust-package.mk

define Package/airoha-pond
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=PON
  TITLE:=Airoha OMCI and OAM agent
  DEPENDS:=$(RUST_PKG_DEPENDS) +kmod-airoha-xpon +ip-full
endef

define Package/airoha-pond/description
 OMCI and OAM protocol agent for Airoha PON interfaces.
endef


define Package/airoha-pond/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/bin/airoha-pond $(1)/usr/sbin/
	$(INSTALL_DIR) $(1)/usr/bin
	$(LN) /usr/sbin/airoha-pond $(1)/usr/bin/pondctl
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/airoha-pond.init $(1)/etc/init.d/airoha-pond
endef

$(eval $(call RustBinPackage,airoha-pond))
$(eval $(call BuildPackage,airoha-pond))
