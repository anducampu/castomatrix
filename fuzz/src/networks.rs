//! Lists of networks (`limits.deny_cidrs_file`): looking an address up finds the same as asking each
//! network.

use std::net::IpAddr;

use cmx_core::config::{Cidr, Networks};

pub fn run(data: &[u8]) {
    let mut numbers = crate::Numbers::of(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let nets: Vec<Cidr> = text.lines().filter_map(|l| l.parse().ok()).collect();
    for net in &nets {
        assert_eq!(net.to_string().parse(), Ok(*net));
        assert!(net.covers(net));
    }
    let all: Networks = nets.iter().copied().collect();
    let check = |ip: IpAddr| {
        let one = nets.iter().any(|n| n.contains(ip));
        assert_eq!(all.contains(ip), one, "{ip}");
    };
    // Around the edges of each, and anywhere.
    for net in &nets {
        let text = net.to_string();
        let (first, bits) = text.split_once('/').expect("a prefix");
        let bits: u32 = bits.parse().expect("a number");
        match first.parse().expect("an address") {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                let last = a | u32::MAX.checked_shr(bits).unwrap_or(0);
                for ip in [a, a.wrapping_sub(1), last, last.wrapping_add(1)] {
                    check(IpAddr::V4(ip.into()));
                    check(IpAddr::V6(std::net::Ipv4Addr::from(ip).to_ipv6_mapped()));
                }
            }
            IpAddr::V6(a) => {
                let a = u128::from(a);
                let last = a | u128::MAX.checked_shr(bits).unwrap_or(0);
                for ip in [a, a.wrapping_sub(1), last, last.wrapping_add(1)] {
                    check(IpAddr::V6(ip.into()));
                }
            }
        }
    }
    let ip: [u8; 4] = std::array::from_fn(|_| numbers.below(256) as u8);
    check(ip.into());
}
