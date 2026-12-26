//! Deterministic remote-module colours derived from a node's IPv4 address.
//!
//! The four IPv4 octets become a quaternion `q = (w, x, y, z) = (a, b, c, d) / 255`,
//! normalized to a unit quaternion (the zero quaternion maps to `#000000`). The
//! canonical red axis `v = (1, 0, 0)` is rotated by `q` with the standard
//! quaternion formula `t = 2 * cross(q_vec, v)`, `v' = v + w * t + cross(q_vec, t)`.
//! Each component of `v'` in `[-1, 1]` is mapped to `[0, 255]` with `round` and
//! formatted as lowercase `#rrggbb`. Non-IPv4 hosts fall back to the first four
//! bytes of `SHA-256(node_id)` treated as four octets.

use sha2::{Digest, Sha256};

/// Parse a strict dotted-quad IPv4 address into its four octets.
pub fn parse_ipv4(ip: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = ip.trim().split('.');
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let value: u16 = part.parse().ok()?;
        if value > 255 {
            return None;
        }
        *slot = value as u8;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

/// Normalize the octets into a unit quaternion `(w, x, y, z)`.
pub fn normalized_quaternion(octets: [u8; 4]) -> Option<[f32; 4]> {
    let q = [
        octets[0] as f32 / 255.0,
        octets[1] as f32 / 255.0,
        octets[2] as f32 / 255.0,
        octets[3] as f32 / 255.0,
    ];
    let norm = (q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]).sqrt();
    if norm == 0.0 {
        return None;
    }
    Some([q[0] / norm, q[1] / norm, q[2] / norm, q[3] / norm])
}

/// Rotate `v = (1, 0, 0)` by `q` and map the result to lowercase `#rrggbb`.
pub fn quaternion_color_for_octets(octets: [u8; 4]) -> String {
    let Some([w, x, y, z]) = normalized_quaternion(octets) else {
        return "#000000".to_string();
    };
    let v = [1.0f32, 0.0, 0.0];
    // t = 2 * cross(q_vec, v)
    let t = [
        2.0 * (y * v[2] - z * v[1]),
        2.0 * (z * v[0] - x * v[2]),
        2.0 * (x * v[1] - y * v[0]),
    ];
    // v' = v + w * t + cross(q_vec, t)
    let cross_t = [
        y * t[2] - z * t[1],
        z * t[0] - x * t[2],
        x * t[1] - y * t[0],
    ];
    let rotated = [
        v[0] + w * t[0] + cross_t[0],
        v[1] + w * t[1] + cross_t[1],
        v[2] + w * t[2] + cross_t[2],
    ];
    let channel = |c: f32| -> u8 {
        ((c + 1.0) * 0.5 * 255.0).round().clamp(0.0, 255.0) as u8
    };
    format!(
        "#{:02x}{:02x}{:02x}",
        channel(rotated[0]),
        channel(rotated[1]),
        channel(rotated[2])
    )
}

/// IPv4 -> quaternion -> RGB hex, or `None` when the string is not an IPv4.
pub fn quaternion_color_for_ipv4(ip: &str) -> Option<String> {
    parse_ipv4(ip).map(quaternion_color_for_octets)
}

/// First four SHA-256 bytes of `node_id` as four octets.
pub fn fallback_octets_from_node_id(node_id: &str) -> [u8; 4] {
    let digest = Sha256::digest(node_id.as_bytes());
    [digest[0], digest[1], digest[2], digest[3]]
}

/// Deterministic colour for a node: its IPv4 host if parseable, otherwise the
/// SHA-256-derived octets of `node_id` (IPv6 / hostname / missing address).
pub fn color_for_node_address(host: Option<&str>, node_id: &str) -> String {
    if let Some(color) = host.and_then(quaternion_color_for_ipv4) {
        color
    } else {
        quaternion_color_for_octets(fallback_octets_from_node_id(node_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_ip_is_stable_and_well_formed() {
        let color = quaternion_color_for_ipv4("101.102.103.104").unwrap();
        assert_eq!(color, "#7dff81");
        assert_eq!(color, quaternion_color_for_ipv4("101.102.103.104").unwrap());
        assert!(color.starts_with('#') && color.len() == 7);
        assert!(color[1..].bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    }

    #[test]
    fn quaternion_normalization_is_unit_length() {
        let q = normalized_quaternion([101, 102, 103, 104]).unwrap();
        let norm = (q[0] * q[0] + q[1] * q[1] + q[2] * q[2] + q[3] * q[3]).sqrt();
        assert!((norm - 1.0).abs() < 1e-5, "norm = {norm}");
        assert!(q.iter().all(|c| *c >= 0.0 && *c <= 1.0));
        assert!(normalized_quaternion([0, 0, 0, 0]).is_none());
        assert_eq!(quaternion_color_for_octets([0, 0, 0, 0]), "#000000");
    }

    #[test]
    fn neighbouring_and_opposite_ips_differ() {
        let base = quaternion_color_for_ipv4("10.20.30.40").unwrap();
        let neighbour = quaternion_color_for_ipv4("10.20.30.41").unwrap();
        let opposite = quaternion_color_for_ipv4("200.220.230.240").unwrap();
        assert_ne!(base, neighbour);
        assert_ne!(base, opposite);
        assert_ne!(neighbour, opposite);
    }

    #[test]
    fn invalid_ips_are_rejected_and_fall_back_to_node_hash() {
        for bad in ["", "localhost", "1.2.3", "1.2.3.4.5", "256.0.0.1", "a.b.c.d", "1.2.3.-4", "::1"] {
            assert!(parse_ipv4(bad).is_none(), "{bad} must be rejected");
            assert!(quaternion_color_for_ipv4(bad).is_none());
        }
        let a = color_for_node_address(Some("not-an-ip"), "node-a");
        assert_eq!(a, color_for_node_address(None, "node-a"));
        assert_ne!(a, color_for_node_address(Some("::1"), "node-b"));
        assert_eq!(
            a,
            quaternion_color_for_ipv4(&{
                let [a, b, c, d] = fallback_octets_from_node_id("node-a");
                format!("{a}.{b}.{c}.{d}")
            })
            .unwrap()
        );
        assert_eq!(color_for_node_address(Some("101.102.103.104"), "node-a"), "#7dff81");
    }
}
