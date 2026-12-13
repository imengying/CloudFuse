//! # 套餐额度推导
//!
//! AWS 光帆的月度流量额度由 **bundleId + 区域** 共同决定：
//! 亚太（孟买 / 悉尼 / 雅加达 / 马来西亚 / 香港）与圣保罗的套餐额度是
//! 其他区域的一半。因此配额查询必须带区域，不能只看 bundleId。
//!
//! 未知 bundle **一律返回 `None`**（界面显示「未识别套餐，请手动填写」），
//! 绝不猜测，也不退回一个「看起来合理」的默认值 —— 猜错会让阈值形同虚设。

/// 标准区域下各套餐的月度流量额度（GB）。
///
/// 数据来源：AWS Lightsail 定价页的「Instance bundle」表。
/// 单位 GB 按 AWS 的十进制口径（1 GB = 10^9 字节），与套餐描述一致。
fn bundle_monthly_gb(bundle_id: &str) -> Option<f64> {
    let id = bundle_id.trim().to_ascii_lowercase();
    // 各套餐的月度流量额度（TB）→ 换算成 GB。
    // AWS 文档：Nano 1 TB / Micro 2 TB / Small 3 TB / Medium 4 TB /
    //          Large 5 TB / XLarge 6 TB / 2XLarge 7 TB。
    let tb = match id.as_str() {
        // Linux / Unix 套餐（含双栈 _1_0/_2_0/_3_0 与纯 IPv6 *_ipv6_3_0）
        "nano_1_0" | "nano_2_0" | "nano_3_0" | "nano_ipv6_3_0" => 1.0,
        "micro_1_0" | "micro_2_0" | "micro_3_0" | "micro_ipv6_3_0" => 2.0,
        "small_1_0" | "small_2_0" | "small_3_0" | "small_ipv6_3_0" => 3.0,
        "medium_1_0" | "medium_2_0" | "medium_3_0" | "medium_ipv6_3_0" => 4.0,
        "large_1_0" | "large_2_0" | "large_3_0" | "large_ipv6_3_0" => 5.0,
        "xlarge_1_0" | "xlarge_2_0" | "xlarge_3_0" | "xlarge_ipv6_3_0" => 6.0,
        "2xlarge_1_0" | "2xlarge_2_0" | "2xlarge_3_0" | "2xlarge_ipv6_3_0" => 7.0,
        // Windows 套餐：流量额度与同级 Linux 相同，只是价格不同
        "nano_win_1_0" | "nano_win_2_0" | "nano_win_3_0" => 1.0,
        "micro_win_1_0" | "micro_win_2_0" | "micro_win_3_0" => 2.0,
        "small_win_1_0" | "small_win_2_0" | "small_win_3_0" => 3.0,
        "medium_win_1_0" | "medium_win_2_0" | "medium_win_3_0" => 4.0,
        "large_win_1_0" | "large_win_2_0" | "large_win_3_0" => 5.0,
        "xlarge_win_1_0" | "xlarge_win_2_0" | "xlarge_win_3_0" => 6.0,
        "2xlarge_win_1_0" | "2xlarge_win_2_0" | "2xlarge_win_3_0" => 7.0,
        _ => return None,
    };
    // AWS Lightsail API 的 gbPerMonthAllocated 按 1 TB = 1024 GB 返回（如 0.5 TB = 512 GB）。
    Some(tb * 1024.0)
}

/// 该区域是否为「半额度」区域（套餐流量与其他区域相比减半）。
///
/// AWS 把亚太的孟买、悉尼、雅加达、马来西亚、香港，以及南美的圣保罗
/// 单列一档：同 bundleId 的实例流量额度只有标准区域的一半。
pub fn is_half_allowance_region(region: &str) -> bool {
    matches!(
        region.trim().to_ascii_lowercase().as_str(),
        "ap-south-1" | "ap-southeast-2" | "ap-southeast-3" | "ap-southeast-5" | "ap-east-1"
            | "sa-east-1"
    )
}

/// 返回某套餐在某区域的月度流量额度（字节）。未知套餐返回 `None`。
pub fn lightsail_bundle_monthly_bytes(bundle_id: &str, region: &str) -> Option<i64> {
    let gb = bundle_monthly_gb(bundle_id)?;
    let gb = if is_half_allowance_region(region) {
        gb / 2.0
    } else {
        gb
    };
    // AWS 口径：1 GB = 10^9 字节
    Some((gb * 1_000_000_000.0) as i64)
}

/// 配额百分比的展示下限：`quota_bytes` 为 `None` 或非正时返回 `None`，
/// 而不是 0 或 100 —— 让前端能区分「未知」与「用了 0%」。
pub fn usage_percent(used_bytes: i64, quota_bytes: Option<i64>) -> Option<f64> {
    let quota = quota_bytes.filter(|q| *q > 0)?;
    let pct = (used_bytes.max(0) as f64 / quota as f64) * 100.0;
    Some(((pct * 100.0).round() / 100.0).clamp(0.0, 9999.99))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_bundles_map_to_gb() {
        assert_eq!(
            lightsail_bundle_monthly_bytes("nano_3_0", "us-east-1"),
            Some(1_024_000_000_000)
        );
        assert_eq!(
            lightsail_bundle_monthly_bytes("medium_3_0", "eu-west-1"),
            Some(4_096_000_000_000)
        );
        assert_eq!(
            lightsail_bundle_monthly_bytes("2xlarge_2_0", "us-west-2"),
            Some(7_168_000_000_000)
        );
    }

    #[test]
    fn bundle_lookup_is_case_insensitive_and_trimmed() {
        assert_eq!(
            lightsail_bundle_monthly_bytes("  NANO_3_0 ", "us-east-1"),
            Some(1_024_000_000_000)
        );
    }

    #[test]
    fn half_allowance_regions_are_halved() {
        for region in [
            "ap-south-1",
            "ap-southeast-2",
            "ap-southeast-3",
            "ap-southeast-5",
            "ap-east-1",
            "sa-east-1",
        ] {
            assert!(is_half_allowance_region(region), "{region} 应为半额度区域");
            assert_eq!(
                lightsail_bundle_monthly_bytes("nano_3_0", region),
                Some(512_000_000_000),
                "{region} 的 nano 额度应为 0.5 TB（512 GB）"
            );
        }
        // 其余区域保持标准额度
        for region in ["us-east-1", "eu-central-1", "ap-northeast-1", "ap-southeast-1"] {
            assert!(!is_half_allowance_region(region));
            assert_eq!(
                lightsail_bundle_monthly_bytes("nano_3_0", region),
                Some(1_024_000_000_000)
            );
        }
    }

    #[test]
    fn unknown_bundle_returns_none() {
        assert_eq!(lightsail_bundle_monthly_bytes("mystery_9_9", "us-east-1"), None);
        assert_eq!(lightsail_bundle_monthly_bytes("", "us-east-1"), None);
    }

    #[test]
    fn usage_percent_distinguishes_unknown_quota() {
        assert_eq!(usage_percent(500, None), None);
        assert_eq!(usage_percent(500, Some(0)), None);
        assert_eq!(usage_percent(500, Some(-1)), None);
        assert_eq!(usage_percent(500, Some(1000)), Some(50.0));
        assert_eq!(usage_percent(0, Some(1000)), Some(0.0));
        // 超限也要给出真实数字，方便界面显示 120%
        assert_eq!(usage_percent(1200, Some(1000)), Some(120.0));
    }
}
