use crate::{BestRoute, IpAddr, IpNet, KillSwitchSpec, NetConfigurator, NetError, RouteSpec};
use futures_util::stream::TryStreamExt;
use rtnetlink::{
    Handle, LinkMessageBuilder, LinkUnspec, RouteMessageBuilder,
    packet_route::{
        address::AddressAttribute,
        route::{RouteAddress, RouteAttribute, RouteScope},
    },
};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use tokio::sync::OnceCell;
use zbus::{Connection, ObjectPath, OwnedObjectPath, OwnedVariant, Proxy, Variant};

use crate::linux_killswitch;

const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
const RESOLV_CONF_BACKUP_PATH: &str = "/etc/resolv.conf.rvpn-backup";
const NETWORKMANAGER_CONF_PATH: &str = "/etc/NetworkManager/NetworkManager.conf";

fn networkmanager_object_gone(error: &impl std::fmt::Display) -> bool {
    let message = error.to_string();
    message.contains("UnknownObject")
        || (message.contains("UnknownMethod") && message.contains("does not exist"))
}

#[derive(Clone)]
pub struct SystemNet {
    handle: Handle,
}

static SYSTEM_BUS: OnceCell<Connection> = OnceCell::const_new();

impl SystemNet {
    pub fn new() -> Result<Self, NetError> {
        let (connection, handle, _) =
            rtnetlink::new_connection().map_err(|e| NetError::Operation(e.to_string()))?;
        tokio::spawn(connection);
        Ok(Self { handle })
    }

    /// Configure DNS for a native client tunnel using the host's available DNS backend.
    pub async fn set_dns_native(&self, name: &str, servers: &[IpAddr]) -> Result<(), NetError> {
        let connection = Self::system_bus().await.ok();
        let nm_default_dns = if let Some(connection) = connection.as_ref() {
            Self::network_manager_uses_default_dns(connection).await
        } else {
            false
        };

        if (Self::network_manager_manages_dns().await || nm_default_dns)
            && let Some(connection) = connection.as_ref()
            && Self::network_manager_service_available(connection).await
        {
            match self.set_dns_networkmanager(name, servers, connection).await {
                Ok(()) => return Ok(()),
                Err(error) => return Err(error),
            }
        }

        if let Some(connection) = connection.as_ref()
            && Self::resolved_service_available(connection)
                .await
                .unwrap_or(false)
        {
            match self.set_dns_resolved(name, servers, connection).await {
                Ok(()) => return Ok(()),
                Err(error) => tracing::warn!(
                    interface = name,
                    %error,
                    "systemd-resolved DNS configuration failed; falling back to resolv.conf"
                ),
            }
        }

        Self::set_dns_resolv_conf_fallback(servers).await
    }

    /// Restore DNS after a client tunnel configured with `set_dns_native` is closed.
    pub async fn revert_dns_native(&self, name: &str) -> Result<(), NetError> {
        let connection = Self::system_bus().await.ok();
        if Self::network_manager_manages_dns().await
            && let Some(connection) = connection.as_ref()
            && Self::network_manager_service_available(connection).await
            && let Err(error) = Self::revert_dns_networkmanager(connection, name).await
        {
            tracing::debug!(interface = name, %error, "no active RVPN NetworkManager DNS profile to restore");
        }

        if let Some(connection) = connection.as_ref()
            && Self::resolved_service_has_owner(connection)
                .await
                .unwrap_or(false)
            && let Err(error) = self.revert_dns_resolved(name, connection).await
        {
            tracing::warn!(interface = name, %error, "could not restore systemd-resolved DNS state");
        }

        Self::revert_dns_resolv_conf_fallback().await
    }

    async fn index(&self, name: &str) -> Result<u32, NetError> {
        let mut links = self
            .handle
            .link()
            .get()
            .match_name(name.to_owned())
            .execute();
        links
            .try_next()
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?
            .map(|link| link.header.index)
            .ok_or_else(|| NetError::InterfaceNotFound(name.to_owned()))
    }

    async fn system_bus() -> Result<Connection, NetError> {
        SYSTEM_BUS
            .get_or_try_init(|| async {
                Connection::system()
                    .await
                    .map_err(|e| NetError::Operation(e.to_string()))
            })
            .await
            .cloned()
    }

    async fn resolved_service_available(connection: &Connection) -> Result<bool, NetError> {
        let dbus = Proxy::new(
            connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        let names: Vec<String> = dbus
            .call("ListActivatableNames", &())
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
        Ok(names.iter().any(|n| n == "org.freedesktop.resolve1"))
    }

    /// Check whether systemd-resolved currently owns its D-Bus name without
    /// asking D-Bus to activate it. During teardown, an inactive resolver has
    /// no per-link state to revert, and trying to activate a missing unit only
    /// produces a noisy failure.
    async fn resolved_service_has_owner(connection: &Connection) -> Result<bool, NetError> {
        let dbus = Proxy::new(
            connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        dbus.call::<_, _, bool>("NameHasOwner", &"org.freedesktop.resolve1")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))
    }

    async fn network_manager_manages_dns() -> bool {
        let Ok(contents) = tokio::fs::read_to_string(NETWORKMANAGER_CONF_PATH).await else {
            return false;
        };

        let mut in_main_section = false;
        for raw_line in contents.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                in_main_section = line.eq_ignore_ascii_case("[main]");
                continue;
            }
            if !in_main_section {
                continue;
            }
            if let Some((key, value)) = line.split_once('=')
                && key.trim().eq_ignore_ascii_case("dns")
                && value.trim().eq_ignore_ascii_case("default")
            {
                return true;
            }
        }
        false
    }

    async fn network_manager_uses_default_dns(connection: &Connection) -> bool {
        Self::network_manager_dns_mode(connection)
            .await
            .is_ok_and(|mode| mode.eq_ignore_ascii_case("default"))
    }

    async fn network_manager_service_available(connection: &Connection) -> bool {
        let Ok(dbus) = Proxy::new(
            connection,
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
        )
        .await
        else {
            return false;
        };
        dbus.call::<_, _, bool>("NameHasOwner", &"org.freedesktop.NetworkManager")
            .await
            .unwrap_or(false)
    }

    /// True when the local NetworkManager configuration delegates DNS to NM
    /// and its D-Bus service is available to create a client tunnel device.
    pub async fn networkmanager_client_tun_available(&self) -> bool {
        let Ok(connection) = Self::system_bus().await else {
            return false;
        };
        Self::network_manager_service_available(&connection).await
            && (Self::network_manager_manages_dns().await
                || Self::network_manager_uses_default_dns(&connection).await)
    }

    /// Ask NetworkManager to create and activate a temporary TUN/TAP profile
    /// for the Linux client. The caller then attaches its packet queue by
    /// opening /dev/net/tun and issuing TUNSETIFF with the returned name.
    #[allow(clippy::too_many_arguments)] // These settings map directly to distinct NetworkManager profile fields.
    pub async fn create_networkmanager_client_tun(
        &self,
        name: &str,
        mtu: u16,
        mode: u32,
        owner_uid: u32,
        group_gid: u32,
        addresses: &[IpNet],
        dns_servers: &[IpAddr],
    ) -> Result<(), NetError> {
        let connection = Self::system_bus().await?;
        if !Self::network_manager_service_available(&connection).await {
            return Err(NetError::Operation(
                "NetworkManager D-Bus service is unavailable".into(),
            ));
        }

        let mut settings: HashMap<&str, HashMap<&str, Variant<'static>>> = HashMap::new();
        let mut connection_settings: HashMap<&str, Variant<'static>> = HashMap::new();
        connection_settings.insert("id", Variant::from(format!("RVPN Client {name}")));
        connection_settings.insert("type", Variant::from("tun"));
        connection_settings.insert("interface-name", Variant::from(name.to_owned()));
        connection_settings.insert("autoconnect", Variant::from(false));
        settings.insert("connection", connection_settings);

        let mut tun_settings: HashMap<&str, Variant<'static>> = HashMap::new();
        tun_settings.insert("mode", Variant::from(mode));
        tun_settings.insert("owner", Variant::from(owner_uid.to_string()));
        tun_settings.insert("group", Variant::from(group_gid.to_string()));
        tun_settings.insert("pi", Variant::from(false));
        settings.insert("tun", tun_settings);

        let v4_addresses: Vec<HashMap<&str, Variant<'static>>> = addresses
            .iter()
            .filter_map(|address| match address {
                IpNet::V4(address) => {
                    let mut data = HashMap::new();
                    data.insert("address", Variant::from(address.addr().to_string()));
                    data.insert("prefix", Variant::from(u32::from(address.prefix_len())));
                    Some(data)
                }
                IpNet::V6(_) => None,
            })
            .collect();
        let v6_addresses: Vec<HashMap<&str, Variant<'static>>> = addresses
            .iter()
            .filter_map(|address| match address {
                IpNet::V6(address) => {
                    let mut data = HashMap::new();
                    data.insert("address", Variant::from(address.addr().to_string()));
                    data.insert("prefix", Variant::from(u32::from(address.prefix_len())));
                    Some(data)
                }
                IpNet::V4(_) => None,
            })
            .collect();

        let mut ipv4_settings: HashMap<&str, Variant<'static>> = HashMap::new();
        ipv4_settings.insert(
            "method",
            Variant::from(
                if v4_addresses.is_empty() && dns_servers.iter().all(|a| a.is_ipv6()) {
                    "disabled"
                } else {
                    "manual"
                },
            ),
        );
        if !v4_addresses.is_empty() {
            ipv4_settings.insert("address-data", Variant::from(v4_addresses));
        }
        let v4_dns: Vec<String> = dns_servers
            .iter()
            .filter(|address| address.is_ipv4())
            .map(ToString::to_string)
            .collect();
        if !v4_dns.is_empty() {
            ipv4_settings.insert("dns-data", Variant::from(v4_dns));
            ipv4_settings.insert("dns-priority", Variant::from(-1_i32));
            ipv4_settings.insert("ignore-auto-dns", Variant::from(true));
        }
        settings.insert("ipv4", ipv4_settings);

        let mut ipv6_settings: HashMap<&str, Variant<'static>> = HashMap::new();
        ipv6_settings.insert(
            "method",
            Variant::from(
                if v6_addresses.is_empty() && dns_servers.iter().all(|a| a.is_ipv4()) {
                    "disabled"
                } else {
                    "manual"
                },
            ),
        );
        if !v6_addresses.is_empty() {
            ipv6_settings.insert("address-data", Variant::from(v6_addresses));
        }
        let v6_dns: Vec<String> = dns_servers
            .iter()
            .filter(|address| address.is_ipv6())
            .map(ToString::to_string)
            .collect();
        if !v6_dns.is_empty() {
            ipv6_settings.insert("dns-data", Variant::from(v6_dns));
            ipv6_settings.insert("dns-priority", Variant::from(-1_i32));
            ipv6_settings.insert("ignore-auto-dns", Variant::from(true));
        }
        settings.insert("ipv6", ipv6_settings);

        let root = ObjectPath::try_from("/")
            .map_err(|e| NetError::Operation(format!("invalid NetworkManager object path: {e}")))?;
        let mut options: HashMap<&str, Variant<'static>> = HashMap::new();
        options.insert("persist", Variant::from("volatile"));
        options.insert("bind-activation", Variant::from("dbus-client"));
        let manager = Proxy::new(
            &connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        let result = manager
            .call::<_, _, (
                OwnedObjectPath,
                OwnedObjectPath,
                HashMap<String, OwnedVariant>,
            )>(
                "AddAndActivateConnection2",
                &(settings, root.clone(), root, options),
            )
            .await
            .map_err(|e| {
                NetError::Operation(format!(
                    "NetworkManager failed to create RVPN client device {name}: {e}"
                ))
            });
        let active_connection = match result {
            Ok((_, active_connection, _)) => active_connection,
            Err(error) => {
                let _ = Self::deactivate_networkmanager_client_tun_on_bus(&connection, name).await;
                return Err(error);
            }
        };
        if let Err(error) = Self::wait_networkmanager_client_tun_active(
            &connection,
            active_connection.as_str(),
            name,
        )
        .await
        {
            let _ = Self::deactivate_networkmanager_client_tun_on_bus(&connection, name).await;
            return Err(error);
        }

        tracing::info!(
            interface = name,
            mtu,
            mode,
            owner_uid,
            group_gid,
            "created and activated RVPN client device through NetworkManager"
        );
        Ok(())
    }

    async fn wait_networkmanager_client_tun_active(
        connection: &Connection,
        active_path: &str,
        name: &str,
    ) -> Result<(), NetError> {
        let active = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            active_path,
            "org.freedesktop.NetworkManager.Connection.Active",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let state: u32 = active
                .get_property("State")
                .await
                .map_err(|e| NetError::Operation(e.to_string()))?;
            match state {
                2 => return Ok(()), // NM_ACTIVE_CONNECTION_STATE_ACTIVATED
                4 => {
                    return Err(NetError::Operation(format!(
                        "NetworkManager deactivated RVPN client device {name} before activation completed"
                    )));
                }
                _ if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                _ => {
                    return Err(NetError::Operation(format!(
                        "timed out waiting for NetworkManager to activate RVPN client device {name}"
                    )));
                }
            }
        }
    }

    pub async fn deactivate_networkmanager_client_tun(&self, name: &str) -> Result<(), NetError> {
        let connection = Self::system_bus().await?;
        Self::deactivate_networkmanager_client_tun_on_bus(&connection, name).await
    }

    async fn deactivate_networkmanager_client_tun_on_bus(
        connection: &Connection,
        name: &str,
    ) -> Result<(), NetError> {
        let manager = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        let profile_id = format!("RVPN Client {name}");
        if let Ok(device) = manager
            .call::<_, _, OwnedObjectPath>("GetDeviceByIpIface", &name)
            .await
        {
            let device_proxy = Proxy::new(
                connection,
                "org.freedesktop.NetworkManager",
                device.as_str(),
                "org.freedesktop.NetworkManager.Device",
            )
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
            let active: OwnedObjectPath = device_proxy
                .get_property("ActiveConnection")
                .await
                .map_err(|e| NetError::Operation(e.to_string()))?;
            if active.as_str() != "/" {
                let active_proxy = Proxy::new(
                    connection,
                    "org.freedesktop.NetworkManager",
                    active.as_str(),
                    "org.freedesktop.NetworkManager.Connection.Active",
                )
                .await
                .map_err(|e| NetError::Operation(e.to_string()))?;
                let id = active_proxy
                    .get_property::<String>("Id")
                    .await
                    .map_err(|e| NetError::Operation(e.to_string()))?;
                if id == profile_id {
                    manager
                        .call::<_, _, ()>("DeactivateConnection", &active)
                        .await
                        .map_err(|e| NetError::Operation(e.to_string()))?;
                }
            }
        }
        Self::delete_networkmanager_profiles(connection, &profile_id).await
    }

    async fn delete_networkmanager_profiles(
        connection: &Connection,
        profile_id: &str,
    ) -> Result<(), NetError> {
        let settings = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/Settings",
            "org.freedesktop.NetworkManager.Settings",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        let profiles: Vec<OwnedObjectPath> = settings
            .call("ListConnections", &())
            .await
            .map_err(|e| NetError::Operation(format!("listing NetworkManager profiles: {e}")))?;

        for path in profiles {
            let profile = Proxy::new(
                connection,
                "org.freedesktop.NetworkManager",
                path.as_str(),
                "org.freedesktop.NetworkManager.Settings.Connection",
            )
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
            let values: HashMap<String, HashMap<String, OwnedVariant>> =
                match profile.call("GetSettings", &()).await {
                    Ok(values) => values,
                    Err(error) if networkmanager_object_gone(&error) => continue,
                    Err(error) => return Err(NetError::Operation(error.to_string())),
                };
            let id = values
                .get("connection")
                .and_then(|section| section.get("id"))
                .and_then(|value| value.try_clone().ok())
                .and_then(|value| String::try_from(value).ok());
            if id.as_deref() != Some(profile_id) {
                continue;
            }

            if let Err(error) = profile.call::<_, _, ()>("Delete", &()).await
                && !networkmanager_object_gone(&error)
            {
                return Err(NetError::Operation(format!(
                    "deleting stale RVPN NetworkManager profile {profile_id}: {error}"
                )));
            }
        }
        Ok(())
    }

    async fn set_dns_resolv_conf_fallback(servers: &[IpAddr]) -> Result<(), NetError> {
        if tokio::fs::metadata(RESOLV_CONF_BACKUP_PATH).await.is_err()
            && let Ok(current) = tokio::fs::read(RESOLV_CONF_PATH).await
        {
            tokio::fs::write(RESOLV_CONF_BACKUP_PATH, current)
                .await
                .map_err(|e| NetError::Operation(format!("backing up resolv.conf: {e}")))?;
        }

        let mut contents = String::from("# Managed by RVPN (systemd-resolved unavailable)\n");
        for server in servers {
            contents.push_str(&format!("nameserver {server}\n"));
        }

        tokio::fs::write(RESOLV_CONF_PATH, contents)
            .await
            .map_err(|e| NetError::Operation(format!("writing resolv.conf: {e}")))
    }

    async fn revert_dns_resolv_conf_fallback() -> Result<(), NetError> {
        if let Ok(backup) = tokio::fs::read(RESOLV_CONF_BACKUP_PATH).await {
            tokio::fs::write(RESOLV_CONF_PATH, backup)
                .await
                .map_err(|e| NetError::Operation(format!("restoring resolv.conf: {e}")))?;
            let _ = tokio::fs::remove_file(RESOLV_CONF_BACKUP_PATH).await;
        }
        Ok(())
    }

    async fn network_manager_dns_mode(connection: &Connection) -> Result<String, NetError> {
        let proxy = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager/DnsManager",
            "org.freedesktop.NetworkManager.DnsManager",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        proxy
            .get_property::<String>("Mode")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))
    }

    async fn set_dns_networkmanager(
        &self,
        name: &str,
        servers: &[IpAddr],
        connection: &Connection,
    ) -> Result<(), NetError> {
        if let Err(e) = Self::revert_dns_networkmanager(connection, name).await {
            tracing::debug!(
                interface = name,
                %e,
                "no stale NetworkManager RVPN DNS profile to clean up before (re)configuring"
            );
        }

        let manager = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;

        let device_path: OwnedObjectPath = manager
            .call("GetDeviceByIpIface", &name)
            .await
            .map_err(|e| {
                NetError::Operation(format!(
                    "NetworkManager does not know about interface {name} yet: {e}"
                ))
            })?;

        let interface_index = self.index(name).await?;
        let mut address_messages = self
            .handle
            .address()
            .get()
            .set_link_index_filter(interface_index)
            .execute();
        let mut tunnel_addresses = Vec::new();
        while let Some(message) = address_messages
            .try_next()
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?
        {
            let address = message
                .attributes
                .into_iter()
                .find_map(|attribute| match attribute {
                    AddressAttribute::Local(address) | AddressAttribute::Address(address) => {
                        Some(address)
                    }
                    _ => None,
                });
            if let Some(address) = address {
                tunnel_addresses.push(IpNet::new(address, message.header.prefix_len).map_err(
                    |e| NetError::Operation(format!("invalid address on interface {name}: {e}")),
                )?);
            }
        }

        let v4_addresses: Vec<HashMap<&str, Variant<'static>>> = tunnel_addresses
            .iter()
            .filter_map(|address| match address {
                IpNet::V4(address) => {
                    let mut data = HashMap::new();
                    data.insert("address", Variant::from(address.addr().to_string()));
                    data.insert("prefix", Variant::from(u32::from(address.prefix_len())));
                    Some(data)
                }
                IpNet::V6(_) => None,
            })
            .collect();

        let v6_addresses: Vec<HashMap<&str, Variant<'static>>> = tunnel_addresses
            .iter()
            .filter_map(|address| match address {
                IpNet::V6(address) => {
                    let mut data = HashMap::new();
                    data.insert("address", Variant::from(address.addr().to_string()));
                    data.insert("prefix", Variant::from(u32::from(address.prefix_len())));
                    Some(data)
                }
                IpNet::V4(_) => None,
            })
            .collect();

        let v4_dns: Vec<u32> = servers
            .iter()
            .filter_map(|addr| match addr {
                IpAddr::V4(v4) => Some(u32::from_be_bytes(v4.octets())),
                IpAddr::V6(_) => None,
            })
            .collect();
        let v6_dns: Vec<Vec<u8>> = servers
            .iter()
            .filter_map(|addr| match addr {
                IpAddr::V6(v6) => Some(v6.octets().to_vec()),
                IpAddr::V4(_) => None,
            })
            .collect();

        if v4_dns.is_empty() && v6_dns.is_empty() {
            return Err(NetError::Operation(
                "no DNS servers to configure via NetworkManager".into(),
            ));
        }

        let mut connection_settings: HashMap<&str, Variant<'static>> = HashMap::new();
        connection_settings.insert("id", Variant::from(format!("RVPN DNS {name}")));
        connection_settings.insert("type", Variant::from("tun"));
        connection_settings.insert("interface-name", Variant::from(name.to_owned()));
        connection_settings.insert("autoconnect", Variant::from(false));

        let mut settings: HashMap<&str, HashMap<&str, Variant<'static>>> = HashMap::new();
        settings.insert("connection", connection_settings);

        // NetworkManager checks a profile's TUN properties against the live
        // device before activating it. Reusing the device path with only a
        // mode setting makes an owned TUN fail that check ("tun owner setting
        // mismatches"). Mirror the actual device properties in this
        // temporary DNS-only profile.
        let tun_device = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            device_path.as_str(),
            "org.freedesktop.NetworkManager.Device.Tun",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;
        let mode = tun_device
            .get_property::<String>("Mode")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
        let owner = tun_device
            .get_property::<i64>("Owner")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
        let group = tun_device
            .get_property::<i64>("Group")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
        let no_pi = tun_device
            .get_property::<bool>("NoPi")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
        let vnet_hdr = tun_device
            .get_property::<bool>("VnetHdr")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;
        let multi_queue = tun_device
            .get_property::<bool>("MultiQueue")
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;

        let mut tun_settings: HashMap<&str, Variant<'static>> = HashMap::new();
        tun_settings.insert(
            "mode",
            Variant::from(match mode.as_str() {
                "tun" => 1_u32,
                "tap" => 2_u32,
                other => {
                    return Err(NetError::Operation(format!(
                        "NetworkManager reported unsupported TUN mode {other:?} for {name}"
                    )));
                }
            }),
        );
        if owner >= 0 {
            tun_settings.insert("owner", Variant::from(owner.to_string()));
        }
        if group >= 0 {
            tun_settings.insert("group", Variant::from(group.to_string()));
        }
        tun_settings.insert("pi", Variant::from(!no_pi));
        tun_settings.insert("vnet-hdr", Variant::from(vnet_hdr));
        tun_settings.insert("multi-queue", Variant::from(multi_queue));
        settings.insert("tun", tun_settings);

        if !v4_dns.is_empty() {
            let mut ipv4_settings: HashMap<&str, Variant<'static>> = HashMap::new();
            ipv4_settings.insert("method", Variant::from("manual"));
            ipv4_settings.insert("address-data", Variant::from(v4_addresses));
            ipv4_settings.insert(
                "dns-data",
                Variant::from(
                    servers
                        .iter()
                        .filter(|a| a.is_ipv4())
                        .map(IpAddr::to_string)
                        .collect::<Vec<_>>(),
                ),
            );
            ipv4_settings.insert("dns-priority", Variant::from(-1_i32));
            ipv4_settings.insert("ignore-auto-dns", Variant::from(true));
            settings.insert("ipv4", ipv4_settings);
        }

        if !v6_dns.is_empty() {
            let mut ipv6_settings: HashMap<&str, Variant<'static>> = HashMap::new();
            ipv6_settings.insert("method", Variant::from("manual"));
            ipv6_settings.insert("address-data", Variant::from(v6_addresses));
            ipv6_settings.insert(
                "dns-data",
                Variant::from(
                    servers
                        .iter()
                        .filter(|a| a.is_ipv6())
                        .map(IpAddr::to_string)
                        .collect::<Vec<_>>(),
                ),
            );
            ipv6_settings.insert("dns-priority", Variant::from(-1_i32));
            ipv6_settings.insert("ignore-auto-dns", Variant::from(true));
            settings.insert("ipv6", ipv6_settings);
        }

        let specific_object = ObjectPath::try_from("/")
            .map_err(|e| NetError::Operation(format!("invalid NetworkManager object path: {e}")))?;
        let mut options: HashMap<&str, Variant<'static>> = HashMap::new();
        options.insert("persist", Variant::from("volatile"));
        options.insert("bind-activation", Variant::from("dbus-client"));

        manager
            .call::<_, _, (OwnedObjectPath, OwnedObjectPath, HashMap<String, OwnedVariant>)>(
                "AddAndActivateConnection2",
                &(settings, device_path, specific_object, options),
            )
            .await
            .map_err(|e| {
                NetError::Operation(format!(
                    "NetworkManager AddAndActivateConnection2 failed for RVPN DNS profile on {name}: {e}"
                ))
            })?;

        tracing::info!(
            interface = name,
            dns = ?servers,
            "configured DNS via NetworkManager (NetworkManager.conf sets dns=default)"
        );
        Ok(())
    }

    async fn revert_dns_networkmanager(
        connection: &Connection,
        name: &str,
    ) -> Result<(), NetError> {
        let manager = Proxy::new(
            connection,
            "org.freedesktop.NetworkManager",
            "/org/freedesktop/NetworkManager",
            "org.freedesktop.NetworkManager",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))?;

        let profile_id = format!("RVPN DNS {name}");
        if let Ok(device) = manager
            .call::<_, _, OwnedObjectPath>("GetDeviceByIpIface", &name)
            .await
        {
            let device_proxy = Proxy::new(
                connection,
                "org.freedesktop.NetworkManager",
                device.as_str(),
                "org.freedesktop.NetworkManager.Device",
            )
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?;

            let active: OwnedObjectPath = device_proxy
                .get_property("ActiveConnection")
                .await
                .map_err(|e| NetError::Operation(e.to_string()))?;
            if active.as_str() != "/" {
                let active_proxy = Proxy::new(
                    connection,
                    "org.freedesktop.NetworkManager",
                    active.as_str(),
                    "org.freedesktop.NetworkManager.Connection.Active",
                )
                .await
                .map_err(|e| NetError::Operation(e.to_string()))?;
                let id = active_proxy
                    .get_property::<String>("Id")
                    .await
                    .map_err(|e| NetError::Operation(e.to_string()))?;
                if id == profile_id {
                    manager
                        .call::<_, _, ()>("DeactivateConnection", &active)
                        .await
                        .map_err(|e| NetError::Operation(e.to_string()))?;
                }
            }
        }

        Self::delete_networkmanager_profiles(connection, &profile_id).await
    }

    async fn resolve_proxy<'a>(
        &self,
        name: &str,
        connection: &'a Connection,
    ) -> Result<Proxy<'a>, NetError> {
        let index = self.index(name).await?;
        let path = format!("/org/freedesktop/resolve1/link/{index}");
        Proxy::new(
            connection,
            "org.freedesktop.resolve1",
            path,
            "org.freedesktop.resolve1.Link",
        )
        .await
        .map_err(|e| NetError::Operation(e.to_string()))
    }

    async fn set_dns_resolved(
        &self,
        name: &str,
        servers: &[IpAddr],
        connection: &Connection,
    ) -> Result<(), NetError> {
        let proxy = self.resolve_proxy(name, connection).await?;
        let addresses: Vec<(i32, Vec<u8>)> = servers
            .iter()
            .map(|address| match address {
                IpAddr::V4(value) => (2_i32, value.octets().to_vec()),
                IpAddr::V6(value) => (10_i32, value.octets().to_vec()),
            })
            .collect();
        proxy
            .call::<_, _, ()>("SetDNS", &addresses)
            .await
            .map_err(|e| {
                NetError::Operation(format!(
                    "systemd-resolved SetDNS failed for interface {name}: {e}"
                ))
            })?;
        proxy
            .call::<_, _, ()>("SetDomains", &vec![("~.".to_owned(), true)])
            .await
            .map_err(|e| {
                NetError::Operation(format!(
                    "systemd-resolved SetDomains failed for interface {name}: {e}"
                ))
            })?;
        proxy
            .call::<_, _, ()>("SetDefaultRoute", &true)
            .await
            .map_err(|e| {
                NetError::Operation(format!(
                    "systemd-resolved SetDefaultRoute failed for interface {name}: {e}"
                ))
            })?;
        Ok(())
    }

    async fn revert_dns_resolved(
        &self,
        name: &str,
        connection: &Connection,
    ) -> Result<(), NetError> {
        let proxy = self.resolve_proxy(name, connection).await?;
        proxy.call::<_, _, ()>("Revert", &()).await.map_err(|e| {
            NetError::Operation(format!(
                "systemd-resolved Revert failed for interface {name}: {e}"
            ))
        })
    }

    fn route_message(
        route: &RouteSpec,
    ) -> Result<rtnetlink::packet_route::route::RouteMessage, NetError> {
        match route.destination {
            IpNet::V4(net) => {
                let mut builder = RouteMessageBuilder::<Ipv4Addr>::new()
                    .destination_prefix(net.addr(), net.prefix_len());
                if let Some(gateway) = route.gateway {
                    let IpAddr::V4(gateway) = gateway else {
                        return Err(NetError::Operation(
                            "IPv4 route cannot use an IPv6 gateway".into(),
                        ));
                    };
                    builder = builder.gateway(gateway);
                }
                if let Some(source) = route.source {
                    let IpAddr::V4(source) = source else {
                        return Err(NetError::Operation(
                            "IPv4 route cannot use an IPv6 source".into(),
                        ));
                    };
                    builder = builder.pref_source(source);
                }
                if let Some(index) = route.interface_index {
                    builder = builder.output_interface(index);
                }
                if route.gateway.is_none() && route.interface_index.is_some() {
                    builder = builder.scope(RouteScope::Link);
                }
                Ok(builder.build())
            }
            IpNet::V6(net) => {
                let mut builder = RouteMessageBuilder::<Ipv6Addr>::new()
                    .destination_prefix(net.addr(), net.prefix_len());
                if let Some(gateway) = route.gateway {
                    let IpAddr::V6(gateway) = gateway else {
                        return Err(NetError::Operation(
                            "IPv6 route cannot use an IPv4 gateway".into(),
                        ));
                    };
                    builder = builder.gateway(gateway);
                }
                if let Some(source) = route.source {
                    let IpAddr::V6(source) = source else {
                        return Err(NetError::Operation(
                            "IPv6 route cannot use an IPv4 source".into(),
                        ));
                    };
                    builder = builder.pref_source(source);
                }
                if let Some(index) = route.interface_index {
                    builder = builder.output_interface(index);
                }
                if route.gateway.is_none() && route.interface_index.is_some() {
                    builder = builder.scope(RouteScope::Link);
                }
                Ok(builder.build())
            }
        }
    }
}

impl NetConfigurator for SystemNet {
    async fn interface_index(&self, name: &str) -> Result<u32, NetError> {
        self.index(name).await
    }

    async fn set_link_up(&self, name: &str) -> Result<(), NetError> {
        let index = self.index(name).await?;
        self.handle
            .link()
            .change(
                LinkMessageBuilder::<LinkUnspec>::new()
                    .index(index)
                    .up()
                    .build(),
            )
            .execute()
            .await
            .map_err(|e| NetError::Operation(e.to_string()))
    }

    async fn add_address(&self, name: &str, address: IpNet) -> Result<(), NetError> {
        let index = self.index(name).await?;
        self.handle
            .address()
            .add(index, address.addr(), address.prefix_len())
            .execute()
            .await
            .map_err(|e| NetError::Operation(e.to_string()))
    }

    async fn replace_route(&self, route: &RouteSpec) -> Result<(), NetError> {
        let message = Self::route_message(route)?;
        let _ = self.handle.route().del(message.clone()).execute().await;
        self.handle
            .route()
            .add(message)
            .execute()
            .await
            .map_err(|e| NetError::Operation(e.to_string()))
    }

    async fn delete_route(&self, route: &RouteSpec) -> Result<(), NetError> {
        let message = Self::route_message(route)?;
        self.handle
            .route()
            .del(message)
            .execute()
            .await
            .map_err(|e| NetError::Operation(e.to_string()))
    }

    async fn best_route_to(&self, destination: IpAddr) -> Result<BestRoute, NetError> {
        let message = match destination {
            IpAddr::V4(ip) => RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(ip, 32)
                .build(),
            IpAddr::V6(ip) => RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(ip, 128)
                .build(),
        };
        let mut routes = self.handle.route().get(message).execute();
        let route = routes
            .try_next()
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?
            .ok_or_else(|| NetError::Operation(format!("no route to {destination}")))?;

        let mut interface_index = None;
        let mut gateway = None;
        let mut source = None;
        for nla in route.attributes {
            match nla {
                RouteAttribute::Oif(index) => interface_index = Some(index),
                RouteAttribute::Gateway(address) => {
                    gateway = match address {
                        RouteAddress::Inet(value) => Some(IpAddr::V4(value)),
                        RouteAddress::Inet6(value) => Some(IpAddr::V6(value)),
                        _ => None,
                    };
                }
                RouteAttribute::PrefSource(address) | RouteAttribute::Source(address) => {
                    source = match address {
                        RouteAddress::Inet(value) => Some(IpAddr::V4(value)),
                        RouteAddress::Inet6(value) => Some(IpAddr::V6(value)),
                        _ => None,
                    };
                }
                _ => {}
            }
        }

        Ok(BestRoute {
            interface_index: interface_index
                .ok_or_else(|| NetError::Operation("route has no output interface".into()))?,
            gateway,
            source,
        })
    }

    async fn set_dns(&self, name: &str, servers: &[IpAddr]) -> Result<(), NetError> {
        let connection = match Self::system_bus().await {
            Ok(connection) => Some(connection),
            Err(error) => {
                tracing::warn!(
                    interface = name,
                    %error,
                    "system D-Bus is unavailable; falling back to backed-up /etc/resolv.conf"
                );
                None
            }
        };

        if let Some(connection) = connection.as_ref()
            && Self::network_manager_service_available(connection).await
            && (Self::network_manager_manages_dns().await
                || Self::network_manager_uses_default_dns(connection).await)
        {
            tracing::info!(
                interface = name,
                "NetworkManager is using its default DNS manager; configuring RVPN DNS through its device profile"
            );
            return self.set_dns_networkmanager(name, servers, connection).await;
        }

        let Some(connection) = connection.as_ref() else {
            return Self::set_dns_resolv_conf_fallback(servers).await;
        };

        if Self::network_manager_manages_dns().await {
            tracing::warn!(
                interface = name,
                "NetworkManager DNS mode is configured but its D-Bus service is unavailable; \
                 using systemd-resolved when available"
            );
        }

        if !Self::resolved_service_available(connection)
            .await
            .unwrap_or(false)
        {
            tracing::warn!(
                interface = name,
                "org.freedesktop.resolve1 is not installed/activatable on this host; \
                 falling back to writing /etc/resolv.conf directly (best-effort — may be \
                 overwritten later by NetworkManager or another DNS manager)"
            );
            return Self::set_dns_resolv_conf_fallback(servers).await;
        }

        match Self::network_manager_dns_mode(connection).await {
            Ok(mode) => {
                tracing::info!(
                    interface = name,
                    nm_dns_mode = %mode,
                    "configuring RVPN DNS via systemd-resolved per-link API"
                );
                if let Err(e) = Self::revert_dns_networkmanager(connection, name).await {
                    tracing::debug!(
                        interface = name,
                        %e,
                        "no stale NetworkManager RVPN DNS profile to clean up"
                    );
                }
            }
            Err(error) => {
                tracing::debug!(
                    %error,
                    "NetworkManager D-Bus unavailable; configuring DNS via systemd-resolved"
                );
            }
        }

        self.set_dns_resolved(name, servers, connection).await
    }

    async fn revert_dns(&self, name: &str) -> Result<(), NetError> {
        let connection = match Self::system_bus().await {
            Ok(connection) => connection,
            Err(_) => return Self::revert_dns_resolv_conf_fallback().await,
        };

        if Self::network_manager_manages_dns().await {
            let resolv_conf_result = Self::revert_dns_resolv_conf_fallback().await;
            let networkmanager_result = Self::revert_dns_networkmanager(&connection, name).await;
            // A NetworkManager-managed DNS host can still have an unmanaged
            // tunnel device. In that case set_dns() temporarily used the
            // resolv.conf fallback instead of creating an NM profile.
            networkmanager_result?;
            return resolv_conf_result;
        }

        if !Self::resolved_service_has_owner(&connection)
            .await
            .unwrap_or(false)
        {
            return Self::revert_dns_resolv_conf_fallback().await;
        }

        if let Err(e) = Self::revert_dns_networkmanager(&connection, name).await {
            tracing::debug!(
                interface = name,
                %e,
                "no NetworkManager RVPN DNS profile to deactivate"
            );
        }

        self.revert_dns_resolved(name, &connection).await
    }

    async fn install_kill_switch(&self, spec: &KillSwitchSpec) -> Result<(), NetError> {
        let spec = spec.clone();
        tokio::task::spawn_blocking(move || linux_killswitch::install(&spec))
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?
    }

    async fn remove_kill_switch(&self, uid: u32) -> Result<(), NetError> {
        tokio::task::spawn_blocking(move || linux_killswitch::remove(uid))
            .await
            .map_err(|e| NetError::Operation(e.to_string()))?
    }
}
