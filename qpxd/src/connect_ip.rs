use anyhow::{Context, Result, anyhow};
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use tokio::io::{Interest, unix::AsyncFd};

#[cfg(unix)]
const DARWIN_AF_INET: u32 = 2;
#[cfg(unix)]
const DARWIN_AF_INET6: u32 = 30;

#[cfg(unix)]
pub(crate) struct SystemIpDevice {
    name: String,
    file: AsyncFd<File>,
    read_frame: Vec<u8>,
    framing: DeviceFraming,
}

#[derive(Clone, Copy)]
#[cfg_attr(
    any(target_os = "macos", target_os = "linux", windows),
    allow(dead_code)
)]
enum DeviceFraming {
    Raw,
    DarwinAddressFamily,
}

#[cfg(unix)]
impl SystemIpDevice {
    // A socket pair exercises the local-device relay without a privileged TUN.
    #[cfg(all(test, feature = "http3"))]
    pub(crate) fn test_pair() -> Result<(Self, std::os::unix::net::UnixStream)> {
        use std::os::fd::OwnedFd;
        let (socket, peer) = std::os::unix::net::UnixStream::pair()?;
        let device = Self::register(
            File::from(OwnedFd::from(socket)),
            "capsule-test".to_owned(),
            DeviceFraming::Raw,
        )?;
        Ok((device, peer))
    }

    pub(crate) fn open(requested_name: Option<&str>, _wintun_dll: Option<&str>) -> Result<Self> {
        let (file, name, framing) = open_platform_device(requested_name)?;
        Self::register(file, name, framing)
    }

    fn register(file: File, name: String, framing: DeviceFraming) -> Result<Self> {
        set_nonblocking(&file)?;
        Ok(Self {
            name,
            // SAFETY: AsyncFd owns this File exclusively. Its descriptor stays
            // open and unchanged for the entire registration.
            file: unsafe { AsyncFd::register(file) }.map_err(std::io::Error::from)?,
            read_frame: Vec::new(),
            framing,
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    pub(crate) async fn recv_packet(&mut self, buffer: &mut [u8]) -> Result<usize> {
        match self.framing {
            DeviceFraming::Raw => Ok(self
                .file
                .async_io(Interest::READABLE, |mut file| file.read(buffer))
                .await?),
            DeviceFraming::DarwinAddressFamily => {
                let framed = &mut self.read_frame;
                framed.resize(buffer.len() + 4, 0);
                let read = self
                    .file
                    .async_io(Interest::READABLE, |mut file| file.read(framed))
                    .await?;
                decode_device_packet(self.framing, &framed[..read], buffer)
            }
        }
    }

    pub(crate) async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
        let framed;
        let packet = match self.framing {
            DeviceFraming::Raw => packet,
            DeviceFraming::DarwinAddressFamily => {
                framed = encode_device_packet(self.framing, packet)?;
                &framed
            }
        };
        // A second write would inject the remainder as a separate IP packet.
        let written = self
            .file
            .async_io(Interest::WRITABLE, |mut file| file.write(packet))
            .await?;
        if written != packet.len() {
            return Err(anyhow!("short CONNECT-IP device packet write"));
        }
        Ok(())
    }
}

#[cfg(unix)]
fn decode_device_packet(framing: DeviceFraming, framed: &[u8], output: &mut [u8]) -> Result<usize> {
    let payload = match framing {
        DeviceFraming::Raw => framed,
        DeviceFraming::DarwinAddressFamily => {
            if framed.len() < 5 {
                return Err(anyhow!("utun packet is missing its address-family header"));
            }
            let family = u32::from_be_bytes(framed[..4].try_into()?);
            if family != DARWIN_AF_INET && family != DARWIN_AF_INET6 {
                return Err(anyhow!("utun packet has an unsupported address family"));
            }
            &framed[4..]
        }
    };
    if payload.len() > output.len() {
        return Err(anyhow!("network device packet exceeds receive buffer"));
    }
    output[..payload.len()].copy_from_slice(payload);
    Ok(payload.len())
}

#[cfg(unix)]
fn encode_device_packet(framing: DeviceFraming, packet: &[u8]) -> Result<Vec<u8>> {
    match framing {
        DeviceFraming::Raw => Ok(packet.to_vec()),
        DeviceFraming::DarwinAddressFamily => {
            let family = match packet.first().map(|byte| byte >> 4) {
                Some(4) => DARWIN_AF_INET,
                Some(6) => DARWIN_AF_INET6,
                _ => return Err(anyhow!("utun packet is not IPv4 or IPv6")),
            };
            let mut framed = Vec::with_capacity(packet.len() + 4);
            framed.extend_from_slice(&family.to_be_bytes());
            framed.extend_from_slice(packet);
            Ok(framed)
        }
    }
}

#[cfg(unix)]
fn set_nonblocking(file: &File) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: as_raw_fd returns the live descriptor owned by this File.
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let next = flags | libc::O_NONBLOCK;
    // SAFETY: the descriptor remains owned and open for the duration of the call.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_SETFL, next) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn open_platform_device(requested_name: Option<&str>) -> Result<(File, String, DeviceFraming)> {
    use std::ffi::CStr;
    use std::os::fd::FromRawFd;

    let unit = match requested_name {
        None | Some("auto") => 0,
        Some(name) => name
            .strip_prefix("utun")
            .ok_or_else(|| anyhow!("macOS CONNECT-IP device must be auto or utunN"))?
            .parse::<u32>()?
            .checked_add(1)
            .ok_or_else(|| anyhow!("utun unit overflow"))?,
    };
    // SAFETY: all constants form the documented macOS system-control socket tuple.
    let fd = unsafe { libc::socket(libc::AF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("create utun control socket");
    }
    let result = (|| -> Result<(File, String, DeviceFraming)> {
        // SAFETY: ctl_info is a plain C structure for which all-zero is a valid input state.
        let mut info: libc::ctl_info = unsafe { std::mem::zeroed() };
        let control_name = b"com.apple.net.utun_control\0";
        if control_name.len() > info.ctl_name.len() {
            return Err(anyhow!("utun control name exceeds ctl_info"));
        }
        for (destination, source) in info.ctl_name.iter_mut().zip(control_name.iter().copied()) {
            *destination = source as libc::c_char;
        }
        // SAFETY: fd is live and info points to writable ctl_info storage.
        if unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut info) } < 0 {
            return Err(std::io::Error::last_os_error()).context("resolve utun control id");
        }
        let address = libc::sockaddr_ctl {
            sc_len: std::mem::size_of::<libc::sockaddr_ctl>() as u8,
            sc_family: libc::AF_SYSTEM as u8,
            ss_sysaddr: libc::AF_SYS_CONTROL as u16,
            sc_id: info.ctl_id,
            sc_unit: unit,
            sc_reserved: [0; 5],
        };
        // SAFETY: address has the expected sockaddr_ctl layout and fd is still live.
        if unsafe {
            libc::connect(
                fd,
                (&raw const address).cast::<libc::sockaddr>(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error()).context("connect utun device");
        }
        let mut name = [0i8; 64];
        let mut name_len = name.len() as libc::socklen_t;
        // SAFETY: name and name_len provide writable storage for UTUN_OPT_IFNAME.
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SYSPROTO_CONTROL,
                libc::UTUN_OPT_IFNAME,
                name.as_mut_ptr().cast(),
                &mut name_len,
            )
        } < 0
        {
            return Err(std::io::Error::last_os_error()).context("read utun interface name");
        }
        // SAFETY: getsockopt returned a NUL-terminated interface name in the fixed buffer.
        let name = unsafe { CStr::from_ptr(name.as_ptr()) }
            .to_str()?
            .to_owned();
        // SAFETY: ownership of the unique live descriptor is transferred to File exactly once.
        let file = unsafe { File::from_raw_fd(fd) };
        Ok((file, name, DeviceFraming::DarwinAddressFamily))
    })();
    if result.is_err() {
        // SAFETY: the error path has not transferred fd ownership to a File.
        unsafe { libc::close(fd) };
    }
    result
}

#[cfg(windows)]
mod wintun {
    use super::*;
    use std::ffi::{c_char, c_void};
    use std::sync::Arc;
    use tokio::sync::Notify;
    use windows_sys::Win32::System::Threading::{
        CloseThreadpoolWait, CreateThreadpoolWait, PTP_CALLBACK_INSTANCE, PTP_WAIT,
        SetThreadpoolWait, WaitForThreadpoolWaitCallbacks,
    };

    type Adapter = *mut c_void;
    type Session = *mut c_void;
    type Handle = *mut c_void;
    type OpenAdapter = unsafe extern "system" fn(*const u16) -> Adapter;
    type CreateAdapter =
        unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> Adapter;
    type CloseAdapter = unsafe extern "system" fn(Adapter);
    type StartSession = unsafe extern "system" fn(Adapter, u32) -> Session;
    type EndSession = unsafe extern "system" fn(Session);
    type GetReadWaitEvent = unsafe extern "system" fn(Session) -> Handle;
    type ReceivePacket = unsafe extern "system" fn(Session, *mut u32) -> *mut u8;
    type ReleaseReceivePacket = unsafe extern "system" fn(Session, *const u8);
    type AllocateSendPacket = unsafe extern "system" fn(Session, u32) -> *mut u8;
    type SendPacket = unsafe extern "system" fn(Session, *const u8);

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryExW(path: *const u16, file: Handle, flags: u32) -> Handle;
        fn GetProcAddress(module: Handle, name: *const c_char) -> *mut c_void;
        fn FreeLibrary(module: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    const LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: u32 = 0x0000_0100;
    const LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: u32 = 0x0000_1000;
    const ERROR_NO_MORE_ITEMS: u32 = 259;

    struct Api {
        module: Handle,
        open_adapter: OpenAdapter,
        create_adapter: CreateAdapter,
        close_adapter: CloseAdapter,
        start_session: StartSession,
        end_session: EndSession,
        get_read_wait_event: GetReadWaitEvent,
        receive_packet: ReceivePacket,
        release_receive_packet: ReleaseReceivePacket,
        allocate_send_packet: AllocateSendPacket,
        send_packet: SendPacket,
    }

    impl Api {
        fn load(path: &str) -> Result<Self> {
            let wide = wide(path);
            // SAFETY: wide is NUL-terminated and the flags restrict dependency lookup to safe paths.
            let module = unsafe {
                LoadLibraryExW(
                    wide.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                )
            };
            if module.is_null() {
                return Err(std::io::Error::last_os_error()).context("load Wintun DLL");
            }
            fn symbol<T>(module: Handle, name: &'static str) -> Result<T> {
                // SAFETY: module is a live Wintun module handle, name is NUL-terminated,
                // and every T is the function-pointer type Wintun declares for that symbol.
                unsafe {
                    let pointer = GetProcAddress(module, name.as_ptr().cast());
                    if pointer.is_null() {
                        FreeLibrary(module);
                        return Err(anyhow!(
                            "Wintun symbol is missing: {}",
                            name.trim_end_matches('\0')
                        ));
                    }
                    Ok(std::mem::transmute_copy::<*mut c_void, T>(&pointer))
                }
            }
            Ok(Self {
                module,
                open_adapter: symbol(module, "WintunOpenAdapter\0")?,
                create_adapter: symbol(module, "WintunCreateAdapter\0")?,
                close_adapter: symbol(module, "WintunCloseAdapter\0")?,
                start_session: symbol(module, "WintunStartSession\0")?,
                end_session: symbol(module, "WintunEndSession\0")?,
                get_read_wait_event: symbol(module, "WintunGetReadWaitEvent\0")?,
                receive_packet: symbol(module, "WintunReceivePacket\0")?,
                release_receive_packet: symbol(module, "WintunReleaseReceivePacket\0")?,
                allocate_send_packet: symbol(module, "WintunAllocateSendPacket\0")?,
                send_packet: symbol(module, "WintunSendPacket\0")?,
            })
        }
    }

    struct Inner {
        api: Api,
        adapter: Adapter,
        session: Session,
    }

    // SAFETY: Wintun handles may move between threads. Only the owning
    // device performs ring I/O, and the wait callback never accesses Inner.
    unsafe impl Send for Inner {}

    impl Drop for Inner {
        fn drop(&mut self) {
            // SAFETY: Inner uniquely owns the live session, adapter, and module in this order.
            unsafe {
                (self.api.end_session)(self.session);
                (self.api.close_adapter)(self.adapter);
                FreeLibrary(self.api.module);
            }
        }
    }

    // One reusable wait per device. A cancelled select arm leaves
    // the registration and any notification intact, not a detached reader.
    struct ReadWait {
        wait: PTP_WAIT,
        ready: Arc<Notify>,
        armed: bool,
    }

    impl ReadWait {
        fn new() -> Result<Self> {
            unsafe extern "system" fn wake(
                _: PTP_CALLBACK_INSTANCE,
                context: *mut c_void,
                _: PTP_WAIT,
                _: u32,
            ) {
                // SAFETY: Drop drains all callbacks before releasing the Arc.
                unsafe { &*context.cast::<Notify>() }.notify_one();
            }
            let ready = Arc::new(Notify::new());
            // SAFETY: the callback borrows the stable Notify allocation and
            // uses the default Windows thread pool.
            let wait = unsafe {
                CreateThreadpoolWait(
                    Some(wake),
                    Arc::as_ptr(&ready).cast_mut().cast(),
                    std::ptr::null(),
                )
            };
            if wait == 0 {
                return Err(std::io::Error::last_os_error()).context("create Wintun read wait");
            }
            Ok(Self {
                wait,
                ready,
                armed: false,
            })
        }

        // SAFETY: the event must remain live until this wait is dropped.
        unsafe fn arm(&mut self, event: Handle) -> Result<()> {
            if event.is_null() {
                return Err(std::io::Error::last_os_error()).context("get Wintun read event");
            }
            if !self.armed {
                // SAFETY: the session owns this event until after ReadWait is dropped.
                unsafe { SetThreadpoolWait(self.wait, event, std::ptr::null()) };
                self.armed = true;
            }
            Ok(())
        }

        async fn notified(&mut self) {
            self.ready.notified().await;
            self.armed = false;
        }
    }

    impl Drop for ReadWait {
        fn drop(&mut self) {
            // SAFETY: disarm, cancel pending callbacks and join running ones
            // before releasing either the callback context or the session.
            unsafe {
                SetThreadpoolWait(self.wait, std::ptr::null_mut(), std::ptr::null());
                WaitForThreadpoolWaitCallbacks(self.wait, 1);
                CloseThreadpoolWait(self.wait);
            }
        }
    }

    pub(crate) struct SystemIpDevice {
        name: String,
        // Field order: stop waiting before Wintun closes the event.
        read: ReadWait,
        inner: Inner,
    }

    impl SystemIpDevice {
        pub(crate) fn open(name: Option<&str>, dll: Option<&str>) -> Result<Self> {
            let name = name.ok_or_else(|| anyhow!("Wintun adapter name is required"))?;
            let dll = dll.ok_or_else(|| anyhow!("absolute wintun_dll path is required"))?;
            let read = ReadWait::new()?;
            let api = Api::load(dll)?;
            let wide_name = wide(name);
            // SAFETY: wide_name is NUL-terminated and api remains loaded for the call.
            let mut adapter = unsafe { (api.open_adapter)(wide_name.as_ptr()) };
            if adapter.is_null() {
                let tunnel_type = wide("qpx");
                // SAFETY: both UTF-16 strings are NUL-terminated and a null GUID is permitted.
                adapter = unsafe {
                    (api.create_adapter)(wide_name.as_ptr(), tunnel_type.as_ptr(), std::ptr::null())
                };
            }
            if adapter.is_null() {
                // SAFETY: no adapter/session owns the module on this error path.
                unsafe { FreeLibrary(api.module) };
                return Err(std::io::Error::last_os_error()).context("open Wintun adapter");
            }
            // SAFETY: adapter is live and the ring capacity satisfies the Wintun API contract.
            let session = unsafe { (api.start_session)(adapter, 4 * 1024 * 1024) };
            if session.is_null() {
                // SAFETY: this path uniquely owns adapter and module and no session was created.
                unsafe {
                    (api.close_adapter)(adapter);
                    FreeLibrary(api.module);
                }
                return Err(std::io::Error::last_os_error()).context("start Wintun session");
            }
            Ok(Self {
                name: name.to_owned(),
                read,
                inner: Inner {
                    api,
                    adapter,
                    session,
                },
            })
        }

        pub(crate) fn name(&self) -> &str {
            &self.name
        }

        pub(crate) async fn recv_packet(&mut self, output: &mut [u8]) -> Result<usize> {
            loop {
                if let Some(len) = receive(&self.inner, output)? {
                    return Ok(len);
                }
                // SAFETY: the session owns the event and outlives the wait.
                unsafe {
                    self.read
                        .arm((self.inner.api.get_read_wait_event)(self.inner.session))?;
                }
                self.read.notified().await;
            }
        }

        pub(crate) async fn send_packet(&mut self, packet: &[u8]) -> Result<()> {
            // Wintun allocates from a ring and reports overflow without waiting.
            send(&self.inner, packet)
        }
    }

    fn receive(inner: &Inner, output: &mut [u8]) -> Result<Option<usize>> {
        let mut size = 0u32;
        // SAFETY: session is live and size points to writable storage.
        let packet = unsafe { (inner.api.receive_packet)(inner.session, &mut size) };
        if packet.is_null() {
            // SAFETY: GetLastError is read immediately after failure.
            if unsafe { GetLastError() } == ERROR_NO_MORE_ITEMS {
                return Ok(None);
            }
            return Err(std::io::Error::last_os_error()).context("receive Wintun packet");
        }
        let size = size as usize;
        let result = if let Some(dst) = output.get_mut(..size) {
            // SAFETY: packet has size readable bytes until released below.
            dst.copy_from_slice(unsafe { std::slice::from_raw_parts(packet, size) });
            Ok(Some(size))
        } else {
            Err(anyhow!("Wintun packet exceeds receive buffer"))
        };
        // SAFETY: release this session's packet exactly once, including on overflow.
        unsafe { (inner.api.release_receive_packet)(inner.session, packet) };
        result
    }

    fn send(inner: &Inner, packet: &[u8]) -> Result<()> {
        let size = u32::try_from(packet.len())?;
        // SAFETY: session is live and size was checked to fit the Wintun API integer width.
        let target = unsafe { (inner.api.allocate_send_packet)(inner.session, size) };
        if target.is_null() {
            return Err(std::io::Error::last_os_error()).context("allocate Wintun packet");
        }
        // SAFETY: target has packet.len() writable bytes and is transferred once to Wintun.
        unsafe {
            std::ptr::copy_nonoverlapping(packet.as_ptr(), target, packet.len());
            (inner.api.send_packet)(inner.session, target);
        }
        Ok(())
    }

    #[cfg(test)]
    #[tokio::test]
    async fn read_wait_survives_cancelled_select_and_rearms() -> Result<()> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

        // SAFETY: unnamed auto-reset event, initially unsignalled.
        let event = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        assert!(!event.is_null());
        // SAFETY: ownership transfers once, and the event outlives read.
        let event = unsafe { OwnedHandle::from_raw_handle(event) };
        let mut read = ReadWait::new()?;
        for _ in 0..2 {
            // SAFETY: the event is held until after the wait is dropped.
            unsafe {
                read.arm(event.as_raw_handle())?;
            }
            assert!(futures_util::FutureExt::now_or_never(read.notified()).is_none());
            // SAFETY: the event is live and writable.
            assert_ne!(unsafe { SetEvent(event.as_raw_handle()) }, 0);
            tokio::time::timeout(std::time::Duration::from_secs(5), read.notified()).await?;
        }
        // SAFETY: exercise shutdown with an outstanding unsignalled wait.
        unsafe {
            read.arm(event.as_raw_handle())?;
        }
        drop(read);
        Ok(())
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(std::iter::once(0)).collect()
    }
}

#[cfg(windows)]
pub(crate) use wintun::SystemIpDevice;

#[cfg(target_os = "linux")]
fn open_platform_device(requested_name: Option<&str>) -> Result<(File, String, DeviceFraming)> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    // `Ioctl` is c_ulong on glibc and c_int on musl, so the request keeps its bit pattern.
    const TUNSETIFF: libc::Ioctl = 0x4004_54ca_u32 as libc::Ioctl;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_CLOEXEC)
        .open("/dev/net/tun")
        .context("open /dev/net/tun")?;
    let requested = requested_name.unwrap_or("qpx%d");
    if requested.is_empty() || requested.len() >= libc::IFNAMSIZ {
        return Err(anyhow!("Linux CONNECT-IP interface name is invalid"));
    }
    let mut request = [0u8; 40];
    request[..requested.len()].copy_from_slice(requested.as_bytes());
    request[16..18].copy_from_slice(&(IFF_TUN | IFF_NO_PI).to_ne_bytes());
    // SAFETY: file is a live /dev/net/tun descriptor and request matches Linux ifreq layout.
    if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, request.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error()).context("create Linux TUN device");
    }
    let name_len = request[..libc::IFNAMSIZ]
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(libc::IFNAMSIZ);
    let name = std::str::from_utf8(&request[..name_len])?.to_owned();
    Ok((file, name, DeviceFraming::Raw))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn device_framing_round_trips_ipv4_and_ipv6() {
        for packet in [vec![0x45, 0, 0, 20], vec![0x60, 0, 0, 0]] {
            for framing in [DeviceFraming::Raw, DeviceFraming::DarwinAddressFamily] {
                let encoded = encode_device_packet(framing, &packet).unwrap();
                let mut decoded = [0u8; 64];
                let len = decode_device_packet(framing, &encoded, &mut decoded).unwrap();
                assert_eq!(&decoded[..len], packet.as_slice());
            }
        }
    }

    #[test]
    fn device_framing_rejects_non_ip_and_unknown_darwin_family() {
        assert!(encode_device_packet(DeviceFraming::DarwinAddressFamily, &[0]).is_err());
        assert!(
            decode_device_packet(
                DeviceFraming::DarwinAddressFamily,
                &[0, 0, 0, 99, 0x45],
                &mut [0u8; 8],
            )
            .is_err()
        );
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn open_platform_device(_requested_name: Option<&str>) -> Result<(File, String, DeviceFraming)> {
    Err(anyhow!(
        "CONNECT-IP has no network device backend on this OS"
    ))
}
