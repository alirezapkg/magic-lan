use std::process::Command;

pub struct RouteGuard {
    cleanup: Vec<Vec<String>>,
}

impl RouteGuard {
    pub fn new() -> Self {
        Self { cleanup: Vec::new() }
    }

    fn run(args: &[&str]) -> Result<(), String> {
        let status = Command::new("ip").args(args).status().map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("ip {} failed", args.join(" ")));
        }
        Ok(())
    }

    pub fn configure(&mut self, iface: &str, ip: &str, prefix: u8, mtu: u16, subnet: &str) -> Result<(), String> {
        Self::run(&["link", "set", "dev", iface, "up"])?;
        self.cleanup.push(vec!["link".into(), "set".into(), "dev".into(), iface.into(), "down".into()]);
        Self::run(&["addr", "add", &format!("{}/{}", ip, prefix), "dev", iface])?;
        self.cleanup.push(vec!["addr".into(), "del".into(), format!("{}/{}", ip, prefix), "dev".into(), iface.into()]);
        Self::run(&["link", "set", "dev", iface, "mtu", &mtu.to_string()])?;
        // route for subnet
        let _ = Self::run(&["route", "add", subnet, "dev", iface]);
        self.cleanup.push(vec!["route".into(), "del".into(), subnet.into(), "dev".into(), iface.into()]);
        let _ = Self::run(&["route", "add", "255.255.255.255/32", "dev", iface]);
        self.cleanup.push(vec!["route".into(), "del".into(), "255.255.255.255/32".into(), "dev".into(), iface.into()]);
        Ok(())
    }
}

impl Drop for RouteGuard {
    fn drop(&mut self) {
        let cleanup = std::mem::take(&mut self.cleanup);
        std::thread::spawn(move || {
            for cmd in cleanup.iter().rev() {
                let args: Vec<&str> = cmd.iter().map(|s| s.as_str()).collect();
                let _ = Command::new("ip").args(&args).status();
            }
        });
    }
}