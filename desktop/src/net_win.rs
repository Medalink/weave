#![allow(
    unsafe_code,
    reason = "Windows IP Helper, token and event APIs require native handles"
)]
use crate::model::TunnelTelemetry;
use std::{
    mem::{size_of, zeroed},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};
use windows_sys::{
    Win32::{
        Foundation::{
            ERROR_ALREADY_EXISTS, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, GetLastError,
            HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        NetworkManagement::IpHelper as ip,
        Networking::WinSock as ws,
        Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation},
        System::Threading as thread,
    },
    core::GUID,
};

pub fn instance(handoff: bool) -> Result<Option<OwnedHandle>, std::io::Error> {
    let name = windows_sys::w!(r"Local\com.medalink.weave.instance");
    // SAFETY: The name is nul-terminated and the main thread retains ownership until process exit.
    unsafe {
        let raw = thread::CreateMutexW(null(), 1, name);
        if raw.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let existing = GetLastError() == ERROR_ALREADY_EXISTS;
        let handle = OwnedHandle::from_raw_handle(raw);
        if existing
            && !(handoff
                && matches!(
                    thread::WaitForSingleObject(raw, 30000),
                    WAIT_OBJECT_0 | WAIT_ABANDONED
                ))
        {
            return Ok(None);
        }
        Ok(Some(handle))
    }
}

pub fn is_elevated() -> bool {
    // SAFETY: The process token is owned on success and the output buffer matches TokenElevation.
    unsafe {
        let mut raw = null_mut();
        if thread::OpenProcessToken(thread::GetCurrentProcess(), TOKEN_QUERY, &mut raw) == 0 {
            return false;
        }
        let token = OwnedHandle::from_raw_handle(raw);
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&raw mut elevation).cast(),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ) != 0
            && elevation.TokenIsElevated != 0
    }
}

pub struct Event(OwnedHandle);
impl Event {
    pub fn new() -> Result<Self, String> {
        // SAFETY: The anonymous manual-reset event has no borrowed security descriptor or name.
        unsafe {
            let h = thread::CreateEventW(null(), 1, 0, null());
            if h.is_null() {
                return Err(std::io::Error::last_os_error().to_string());
            }
            Ok(Self(OwnedHandle::from_raw_handle(h)))
        }
    }
    fn raw(&self) -> HANDLE {
        self.0.as_raw_handle()
    }
    pub fn signal(&self) {
        // SAFETY: The owning handle stays live through the call.
        unsafe {
            thread::SetEvent(self.raw());
        }
    }
    pub fn stopped(&self) -> bool {
        // SAFETY: The event belongs to self and is never reset by the worker.
        unsafe { thread::WaitForSingleObject(self.raw(), 0) == WAIT_OBJECT_0 }
    }
}

pub struct SocketEvent {
    event: Event,
    socket: ws::SOCKET,
}
impl SocketEvent {
    pub fn register(socket: ws::SOCKET) -> Result<Self, String> {
        let event = Event::new()?;
        // SAFETY: The pump owns the connected socket until after the event is dropped.
        unsafe {
            if ws::WSAEventSelect(
                socket,
                event.raw() as isize,
                (ws::FD_READ | ws::FD_WRITE | ws::FD_CLOSE) as i32,
            ) != 0
            {
                return Err(std::io::Error::from_raw_os_error(ws::WSAGetLastError()).to_string());
            }
        }
        Ok(Self { event, socket })
    }

    pub fn wait(&self, stop: &Event, read: Option<wintun::HANDLE>, ms: u32) -> Result<(), String> {
        let handles = [
            stop.raw(),
            self.event.raw(),
            read.unwrap_or_default() as HANDLE,
        ];
        let count = if read.is_some() { 3 } else { 2 };
        // SAFETY: Handles belong to the live stop event, socket event and current Wintun session.
        unsafe {
            match thread::WaitForMultipleObjects(count, handles.as_ptr(), 0, ms) {
                WAIT_OBJECT_0 | WAIT_TIMEOUT | 2 => Ok(()),
                1 => {
                    let mut events = zeroed();
                    if ws::WSAEnumNetworkEvents(self.socket, self.event.raw() as isize, &mut events)
                        != 0
                        || events.iErrorCode.iter().any(|&code| code != 0)
                        || events.lNetworkEvents & ws::FD_CLOSE as i32 != 0
                    {
                        return Err("Gateway closed the tunnel.".into());
                    }
                    Ok(())
                }
                _ => Err(std::io::Error::last_os_error().to_string()),
            }
        }
    }
}

fn check(code: u32) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(std::io::Error::from_raw_os_error(code as i32).to_string())
    }
}

fn addr(ip: Ipv4Addr) -> ws::SOCKADDR_INET {
    // SAFETY: Unused bytes of the larger IPv6 union member must remain zero.
    let mut sa: ws::SOCKADDR_INET = unsafe { zeroed() };
    sa.Ipv4 = ws::SOCKADDR_IN {
        sin_family: ws::AF_INET,
        sin_port: 0,
        sin_addr: ws::IN_ADDR {
            S_un: ws::IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(ip.octets()),
            },
        },
        sin_zero: [0; 8],
    };
    sa
}

fn addr6(address: Ipv6Addr) -> ws::SOCKADDR_INET {
    ws::SOCKADDR_INET {
        Ipv6: ws::SOCKADDR_IN6 {
            sin6_family: ws::AF_INET6,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: ws::IN6_ADDR {
                u: ws::IN6_ADDR_0 {
                    Byte: address.octets(),
                },
            },
            Anonymous: ws::SOCKADDR_IN6_0 { sin6_scope_id: 0 },
        },
    }
}

fn uplink(dest: ws::SOCKADDR_INET) -> Result<(u32, ws::SOCKADDR_INET), String> {
    // SAFETY: Both outputs are writable and the input address includes its family.
    unsafe {
        let mut route = zeroed();
        let mut source = zeroed();
        check(ip::GetBestRoute2(
            null(),
            0,
            null(),
            &dest,
            0,
            &mut route,
            &mut source,
        ))?;
        Ok((route.InterfaceIndex, route.NextHop))
    }
}

fn interface(index: u32, family: ws::ADDRESS_FAMILY) -> Result<ip::MIB_IPINTERFACE_ROW, String> {
    // SAFETY: Each lookup gets a fresh row initialized with the adapter index and address family.
    unsafe {
        let mut attempts = 10;
        loop {
            let mut row = zeroed();
            ip::InitializeIpInterfaceEntry(&mut row);
            row.InterfaceIndex = index;
            row.Family = family;
            let code = ip::GetIpInterfaceEntry(&mut row);
            attempts -= 1;
            if code != ERROR_NOT_FOUND || attempts == 0 {
                check(code)?;
                return Ok(row);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

fn ipv4(value: &str) -> Result<Ipv4Addr, String> {
    value
        .parse()
        .map_err(|_| "Invalid IPv4 setting from gateway.".into())
}
pub fn prefix(mask: &str) -> Result<u8, String> {
    if let Ok(bits) = mask.parse::<u8>()
        && bits <= 32
    {
        return Ok(bits);
    }
    let mask = u32::from(ipv4(mask)?);
    if mask.leading_ones() + mask.trailing_zeros() != 32 {
        return Err("Non-contiguous gateway netmask.".into());
    }
    Ok(mask.leading_ones() as u8)
}
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct Route(pub Ipv4Addr, pub u8);
impl Route {
    fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(self.0) ^ u32::from(ip)).leading_zeros() >= u32::from(self.1)
    }

    pub fn parse(value: &str) -> Result<Self, String> {
        let (network, mask) = value.split_once('/').ok_or("Missing network prefix.")?;
        let bits = prefix(mask.trim())?;
        let base = u32::from(ipv4(network.trim())?)
            & u32::MAX
                .checked_shl(32 - u32::from(bits))
                .unwrap_or_default();
        Ok(Self(base.into(), bits))
    }
}

pub struct ActiveNetworkConfig {
    routes: Vec<ip::MIB_IPFORWARD_ROW2>,
    address: Option<ip::MIB_UNICASTIPADDRESS_ROW>,
    dns: Option<(GUID, ip::DNS_INTERFACE_SETTINGS)>,
}

impl ActiveNetworkConfig {
    fn add(
        &mut self,
        index: u32,
        next: ws::SOCKADDR_INET,
        dest: ws::SOCKADDR_INET,
        prefix: u8,
    ) -> Result<(), String> {
        // SAFETY: InitializeIpForwardEntry fills an aligned row and Create copies its address fields.
        unsafe {
            let mut row = zeroed();
            ip::InitializeIpForwardEntry(&mut row);
            row.InterfaceIndex = index;
            row.NextHop = next;
            row.DestinationPrefix.Prefix = dest;
            row.DestinationPrefix.PrefixLength = prefix;
            row.Metric = 0;
            let code = ip::CreateIpForwardEntry2(&row);
            if code != ERROR_OBJECT_ALREADY_EXISTS {
                check(code)?;
                self.routes.push(row);
            }
        }
        Ok(())
    }

    pub fn apply(
        index: u32,
        server: IpAddr,
        telemetry: &TunnelTelemetry,
        bits: u8,
        exclude: &[Route],
    ) -> Result<Self, String> {
        let mut config = Self {
            routes: Vec::new(),
            address: None,
            dns: None,
        };
        let full = telemetry.split_include.iter().any(|s| s == "0.0.0.0/0");
        let (gateway, prefix) = match server {
            IpAddr::V4(ip) => (addr(ip), 32),
            IpAddr::V6(ip) => (addr6(ip), 128),
        };
        let (index_out, next) = uplink(gateway)?;
        config.add(index_out, next, gateway, prefix)?;
        for &route in exclude {
            if route == Route(Ipv4Addr::UNSPECIFIED, 32) {
                continue;
            }
            let dest = addr(route.0);
            let (index_out, next) = uplink(dest)?;
            config.add(index_out, next, dest, route.1)?
        }
        let mut iface = interface(index, ws::AF_INET)?;
        // SAFETY: The index belongs to the adapter, and all rows remain owned until removal.
        unsafe {
            iface.SitePrefixLength = 0;
            iface.NlMtu = telemetry.mtu;
            iface.UseAutomaticMetric = 0;
            iface.Metric = if full { 1 } else { 50 };
            check(ip::SetIpInterfaceEntry(&mut iface))?;
            let mut row = zeroed();
            ip::InitializeUnicastIpAddressEntry(&mut row);
            row.InterfaceLuid = iface.InterfaceLuid;
            row.Address = addr(ipv4(&telemetry.client_ipv4)?);
            row.OnLinkPrefixLength = bits;
            row.DadState = ws::IpDadStatePreferred;
            check(ip::CreateUnicastIpAddressEntry(&row))?;
            config.address = Some(row);
            let mut guid = zeroed();
            check(ip::ConvertInterfaceLuidToGuid(
                &iface.InterfaceLuid,
                &mut guid,
            ))?;
            config.configure_dns(guid, telemetry)?;
        }
        let on_link = addr(Ipv4Addr::UNSPECIFIED);
        for target in &telemetry.split_include {
            let route = Route::parse(target)?;
            if (server != route.0 || route.1 != 32) && !exclude.contains(&route) {
                config.add(index, on_link, addr(route.0), route.1)?
            }
        }
        for &dns in &telemetry.dns_servers {
            if server != dns && !exclude.iter().any(|route| route.contains(dns)) {
                config.add(index, on_link, addr(dns), 32)?;
            }
        }
        if full && interface(index, ws::AF_INET6).is_ok() {
            let next = addr6(Ipv6Addr::UNSPECIFIED);
            for network in [Ipv6Addr::UNSPECIFIED, Ipv6Addr::from(1u128 << 127)] {
                let _ = config.add(index, next, addr6(network), 1);
            }
        }
        Ok(config)
    }

    fn configure_dns(&mut self, guid: GUID, telemetry: &TunnelTelemetry) -> Result<(), String> {
        if telemetry.dns_servers.is_empty()
            && telemetry.default_domain.is_none()
            && telemetry.split_dns.is_empty()
        {
            return Ok(());
        }
        let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<_>>();
        let mut servers = wide(
            &telemetry
                .dns_servers
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(","),
        );
        let domains = telemetry
            .default_domain
            .iter()
            .chain(&telemetry.split_dns)
            .map(String::as_str)
            .collect::<Vec<_>>();
        let mut domain = wide(domains.first().copied().unwrap_or_default());
        let mut search = wide(&domains.join(","));
        // SAFETY: Windows allocates the prior strings until FreeInterfaceDnsSettings. Set copies the new strings synchronously.
        unsafe {
            let mut old: ip::DNS_INTERFACE_SETTINGS = zeroed();
            old.Version = ip::DNS_INTERFACE_SETTINGS_VERSION1;
            check(ip::GetInterfaceDnsSettings(guid, &mut old))?;
            let mut settings: ip::DNS_INTERFACE_SETTINGS = zeroed();
            settings.Version = old.Version;
            if servers.len() > 1 {
                settings.Flags |= u64::from(ip::DNS_SETTING_NAMESERVER);
                settings.NameServer = servers.as_mut_ptr()
            }
            if domain.len() > 1 {
                settings.Flags |= u64::from(ip::DNS_SETTING_DOMAIN | ip::DNS_SETTING_SEARCHLIST);
                settings.Domain = domain.as_mut_ptr();
                settings.SearchList = search.as_mut_ptr()
            }
            old.Flags = settings.Flags;
            self.dns = Some((guid, old));
            check(ip::SetInterfaceDnsSettings(guid, &settings))
        }
    }
}

impl Drop for ActiveNetworkConfig {
    fn drop(&mut self) {
        // SAFETY: Only successfully installed rows and the owned DNS snapshot are released, before adapter teardown.
        unsafe {
            if let Some((guid, mut settings)) = self.dns.take() {
                ip::SetInterfaceDnsSettings(guid, &settings);
                ip::FreeInterfaceDnsSettings(&mut settings);
            }
            for row in self.routes.iter().rev() {
                ip::DeleteIpForwardEntry2(row);
            }
            if let Some(row) = self.address.take() {
                ip::DeleteUnicastIpAddressEntry(&row);
            }
        }
    }
}
