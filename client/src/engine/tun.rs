use std::io;
use std::os::unix::io::{AsRawFd, RawFd};
use tokio::io::unix::AsyncFd;

pub struct Tun {
    fd: AsyncFd<RawFd>,
    name: String,
}

impl Tun {
    pub fn open(mtu: u16) -> Result<Self, String> {
        let name = format!("mlan{}", std::process::id() % 10000);
        use std::ffi::CString;
        let fd = unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR) };
        if fd < 0 {
            return Err(format!("open /dev/net/tun failed: {}", io::Error::last_os_error()));
        }
        let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
        let name_bytes = name.as_bytes();
        if name_bytes.len() >= libc::IFNAMSIZ {
            unsafe { libc::close(fd) };
            return Err("interface name too long".into());
        }
        for (i, b) in name_bytes.iter().enumerate() {
            ifr.ifr_name[i] = *b as i8;
        }
        ifr.ifr_ifru.ifru_flags = (libc::IFF_TUN | libc::IFF_NO_PI) as i16;
        let ret = unsafe { libc::ioctl(fd, libc::TUNSETIFF as _, &mut ifr) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("TUNSETIFF failed: {err}"));
        }
        let fd = unsafe { AsyncFd::new(fd).map_err(|e| e.to_string())? };
        let actual = unsafe {
            // read back name
            let mut buf = [0i8; libc::IFNAMSIZ];
            for i in 0..libc::IFNAMSIZ {
                buf[i] = ifr.ifr_name[i];
            }
            let cstr = std::ffi::CStr::from_ptr(buf.as_ptr());
            cstr.to_string_lossy().to_string()
        };
        let tun = Self { fd, name: actual };
        // set mtu via ip? best effort using ifreq
        let _ = mtu;
        Ok(tun)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn read(&self, buf: &mut [u8]) -> Result<usize, io::Error> {
        loop {
            let mut guard = self.fd.readable().await?;
            let ret = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
            if ret >= 0 {
                return Ok(ret as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err(err);
        }
    }

    pub async fn write(&self, buf: &[u8]) -> Result<usize, io::Error> {
        loop {
            let mut guard = self.fd.writable().await?;
            let ret = unsafe { libc::write(self.fd.as_raw_fd(), buf.as_ptr() as *const _, buf.len()) };
            if ret >= 0 {
                return Ok(ret as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                guard.clear_ready();
                continue;
            }
            return Err(err);
        }
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd.as_raw_fd()) };
    }
}