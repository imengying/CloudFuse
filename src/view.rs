//! # 展示层计算
//!
//! 所有「把字节换算成人类可读文本」「把百分比映射成语义色阶」这类逻辑
//! 都放在这里，由后端算好再下发。
//!
//! ## 为什么不用前端算
//!
//! * **一致性**：同一个数值在卡片、图表、通知里必须长得一样。前端各写一份
//!   `bytes / 1e9 + ' GB'`，一旦有人改了单位（GB ↔ GiB），就会出现
//!   「卡片说 1.00 GB、通知说 1.07 GB」这种无法解释的差异。
//! * **可测试**：Rust 侧能对边界值（0、恰好 1000、负数、超大值）写单元测试，
//!   前端只负责把字符串塞进 DOM。
//! * **单位口径只有一处**：项目统一用十进制 GB（1 GB = 10^9 字节），
//!   这个约定写在 [`GB`] 上，任何需要换回字节的地方都引它。
//!
//! 前端因此只剩下「怎么排版」，不再有「怎么计算」。

/// 十进制 GB。**全项目唯一的单位口径**。
///
/// 与云厂商账单一致（它们按 10^9 计），不是 GiB（2^30）。
pub const GB: i64 = 1_000_000_000;

/// 进度条的语义色阶。
///
/// 阈值 80% / 100% 是与界面提示文案配套的：≥80% 显示「接近超额线」，
/// ≥100% 显示「已超限」。放在后端是为了让颜色与文案永远同源。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageTone {
    /// 额度未知（`quota_bytes` 为 `None`）。
    Unknown,
    Ok,
    Warn,
    Danger,
}

impl UsageTone {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Danger => "danger",
        }
    }
}

/// 由占用百分比决定色阶。
pub fn tone_for_percent(percent: Option<f64>) -> UsageTone {
    match percent {
        None => UsageTone::Unknown,
        Some(pct) if pct >= 100.0 => UsageTone::Danger,
        Some(pct) if pct >= 80.0 => UsageTone::Warn,
        Some(_) => UsageTone::Ok,
    }
}

/// 进度条填充宽度（0..=100）。额度未知时为 0。
pub fn bar_width(percent: Option<f64>) -> f64 {
    percent.map(|p| p.clamp(0.0, 100.0)).unwrap_or(0.0)
}

/// 阈值在进度条上的刻度位置（百分比，1..=99）。
///
/// 只有在「阈值存在且小于额度」时才有意义 —— 阈值 ≥ 额度时那条线会贴到
/// 右边缘，看起来像第二个进度条，反而误导。所以这种情况返回 `None`，
/// 由调用方改成文字说明。
pub fn threshold_tick(threshold_bytes: i64, quota_bytes: Option<i64>) -> Option<f64> {
    let quota = quota_bytes.filter(|quota| *quota > 0)?;
    if threshold_bytes <= 0 || threshold_bytes >= quota {
        return None;
    }
    let percent = threshold_bytes as f64 / quota as f64 * 100.0;
    // 贴边会让刻度看不见，钳到 1..=99
    Some((percent.clamp(1.0, 99.0) * 100.0).round() / 100.0)
}

/// 百分比展示文本（一位小数）。额度未知时返回 `None`。
pub fn percent_text(percent: Option<f64>) -> Option<String> {
    percent.map(|p| format!("{p:.1}%"))
}

/// 字节 → 十进制 GB 的数值（用于表单输入框，保留两位小数）。
///
/// 表单里用户填的是 GB，提交前要乘回 [`GB`]；这一对换算必须成对使用，
/// 所以两个方向都放在这里。
pub fn bytes_to_gb(bytes: i64) -> f64 {
    let scaled = bytes.max(0) as f64 / GB as f64;
    (scaled * 100.0).round() / 100.0
}

/// 十进制 GB → 字节。非法或负数返回 `None`（调用方据此拒绝提交，
/// 而不是把它当成 0 —— 额度算成 0 会让熔断永不触发）。
pub fn gb_to_bytes(gb: f64) -> Option<i64> {
    if !gb.is_finite() || gb < 0.0 {
        return None;
    }
    let bytes = (gb * GB as f64).round();
    if bytes > i64::MAX as f64 {
        return None;
    }
    Some(bytes as i64)
}

/// 公网地址的遮罩形式。
///
/// 面板默认遮盖 IP：运维截图、共享屏幕时不该把完整地址露出去。
/// 遮罩规则按协议区分，IPv4 保留前两段，IPv6 保留前两组。
///
/// 这段逻辑放在后端是为了让它可测试 —— 遮罩写错会泄露本该隐藏的地址，
/// 而这类错误在界面上「看起来正常」。
pub fn mask_address(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains(':') {
        // IPv6：保留前两组（通常已足够定位子网）
        let mut parts = trimmed.split(':');
        let first = parts.next().unwrap_or("0");
        let second = parts.next().unwrap_or("0");
        return format!("{}:{}:*", if first.is_empty() { "0" } else { first }, if second.is_empty() { "0" } else { second });
    }
    // IPv4：保留前两段
    let head: Vec<&str> = trimmed.split('.').take(2).collect();
    if head.len() < 2 {
        // 不是可识别的地址（例如主机名），整段遮掉
        return "***".to_string();
    }
    format!("{}.*.*", head.join("."))
}

/// 按 `UTC±HH` 偏移格式化毫秒时间戳为 `MM/DD HH:MM`（用于 Cron 预览，与浏览器本地时区无关）。
pub fn format_in_timezone(ms: i64, tz: &str) -> String {
    use chrono::{DateTime, Datelike, Timelike};
    let offset_ms = i64::from(crate::models::utc_offset_minutes(tz)) * 60_000;
    let Some(dt) = DateTime::from_timestamp_millis(ms.saturating_add(offset_ms)) else {
        return String::new();
    };
    format!(
        "{:02}/{:02} {:02}:{:02}",
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute()
    )
}

/// 图表时间轴上的单个槽位（由后端对齐槽位并计算同账期增量，前端只做渲染）。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TimelineSlot {
    pub label: String,
    pub tooltip_label: String,
    pub used_bytes: Option<i64>,
    pub delta_bytes: Option<i64>,
    pub period: Option<String>,
}

/// 把原始采样点规整为固定槽位（25 个小时槽或 31 个日槽）并计算同账期内紧邻槽位增量。
///
/// * `hourly = true`：`offset_minutes` 为面板时区偏移（`app.timezone`），标签格式化为 `HH:00`；
/// * `hourly = false`：`offset_minutes` 为厂商日账期时区偏移（阿里云 `+480`，AWS `0`），标签格式化为 `M/D`。
pub fn build_timeline_slots(
    samples: &[crate::models::UsageSample],
    hourly: bool,
    now_ms: i64,
    offset_minutes: i32,
) -> Vec<TimelineSlot> {
    use chrono::{DateTime, Datelike, Timelike};
    use std::collections::HashMap;

    const HOUR_MS: i64 = 3_600_000;
    const DAY_MS: i64 = 86_400_000;

    let step = if hourly { HOUR_MS } else { DAY_MS };
    let count = if hourly {
        crate::models::CHART_HOURLY_POINTS as usize
    } else {
        crate::models::CHART_DAILY_POINTS as usize
    };
    let offset_ms = i64::from(offset_minutes) * 60_000;
    let bucket_offset = if hourly { 0 } else { offset_ms };
    let bucket_of = |ts: i64| -> i64 { (ts + bucket_offset).div_euclid(step) * step - bucket_offset };

    let anchor = samples
        .iter()
        .map(|sample| bucket_of(sample.recorded_at))
        .fold(bucket_of(now_ms), i64::max);
    let start = anchor - (count as i64 - 1) * step;

    let mut by_bucket: HashMap<i64, &crate::models::UsageSample> = HashMap::with_capacity(samples.len());
    for sample in samples {
        let bucket = bucket_of(sample.recorded_at);
        by_bucket
            .entry(bucket)
            .and_modify(|prev| {
                if sample.recorded_at >= prev.recorded_at {
                    *prev = sample;
                }
            })
            .or_insert(sample);
    }

    let mut slots = Vec::with_capacity(count);
    let mut prev_sample: Option<&crate::models::UsageSample> = None;

    for i in 0..count {
        let ts = start + i as i64 * step;
        let sample = by_bucket.get(&ts).copied();
        let (label, tooltip_label) =
            match DateTime::from_timestamp_millis(ts.saturating_add(offset_ms)) {
                Some(dt) if hourly => (
                    format!("{:02}:00", dt.hour()),
                    format!("{}/{} {:02}:00", dt.month(), dt.day(), dt.hour()),
                ),
                Some(dt) => (
                    format!("{}/{}", dt.month(), dt.day()),
                    format!("{}/{}/{}", dt.year(), dt.month(), dt.day()),
                ),
                None => (String::new(), String::new()),
            };

        // 只对比紧邻的前一个槽位：中间缺采样或跨账期时返回 None，避免把跨时段差值归入单槽。
        let delta_bytes = match (sample, prev_sample) {
            (Some(curr), Some(prev))
                if curr.period == prev.period && curr.used_bytes >= prev.used_bytes =>
            {
                Some(curr.used_bytes - prev.used_bytes)
            }
            _ => None,
        };
        prev_sample = sample;

        slots.push(TimelineSlot {
            label,
            tooltip_label,
            used_bytes: sample.map(|s| s.used_bytes),
            delta_bytes,
            period: sample.map(|s| s.period.clone()),
        });
    }

    slots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tone_follows_the_same_thresholds_as_the_copy() {
        assert_eq!(tone_for_percent(None), UsageTone::Unknown);
        assert_eq!(tone_for_percent(Some(0.0)), UsageTone::Ok);
        assert_eq!(tone_for_percent(Some(79.9)), UsageTone::Ok);
        assert_eq!(tone_for_percent(Some(80.0)), UsageTone::Warn);
        assert_eq!(tone_for_percent(Some(99.9)), UsageTone::Warn);
        assert_eq!(tone_for_percent(Some(100.0)), UsageTone::Danger);
        assert_eq!(tone_for_percent(Some(500.0)), UsageTone::Danger);
    }

    #[test]
    fn bar_width_clamps_to_full() {
        assert_eq!(bar_width(None), 0.0);
        assert_eq!(bar_width(Some(42.5)), 42.5);
        assert_eq!(bar_width(Some(150.0)), 100.0, "超额时条不应溢出容器");
        assert_eq!(bar_width(Some(-5.0)), 0.0);
    }

    #[test]
    fn percent_text_keeps_one_decimal() {
        assert_eq!(percent_text(Some(10.0)).as_deref(), Some("10.0%"));
        assert_eq!(percent_text(Some(10.04)).as_deref(), Some("10.0%"));
        assert_eq!(percent_text(Some(120.46)).as_deref(), Some("120.5%"));
        assert_eq!(percent_text(None), None);
    }

    /// GB ↔ 字节必须严格互逆：表单里填 1000 存进库是 1e12，
    /// 再读出来还应当是 1000，不能变成 999.99 或 1000.01。
    #[test]
    fn threshold_tick_only_meaningful_below_quota() {
        // 用十进制 GB 做单位，读起来直观
        let gb = |n: i64| n * GB;

        // 阈值 80 / 额度 100 → 刻度在 80%
        assert_eq!(threshold_tick(gb(80), Some(gb(100))), Some(80.0));
        // 阈值 ≥ 额度：不该画刻度（会像第二条进度条）
        assert_eq!(threshold_tick(gb(100), Some(gb(100))), None);
        assert_eq!(threshold_tick(gb(150), Some(gb(100))), None);
        // 没设阈值 / 额度未知
        assert_eq!(threshold_tick(0, Some(gb(100))), None);
        assert_eq!(threshold_tick(gb(80), None), None);
        assert_eq!(threshold_tick(gb(80), Some(0)), None);

        // 极小的阈值钳到 1%，极大的钳到 99% —— 贴边就看不见了
        assert_eq!(threshold_tick(1, Some(gb(1000))), Some(1.0));
        assert_eq!(threshold_tick(gb(1000) - 1, Some(gb(1000))), Some(99.0));
    }

    #[test]
    fn mask_address_keeps_enough_to_recognize() {
        assert_eq!(mask_address("54.0.0.1"), "54.0.*.*");
        assert_eq!(mask_address("47.243.123.45"), "47.243.*.*");
        assert_eq!(
            mask_address("2600:1f18:1234:5678::1"),
            "2600:1f18:*",
            "IPv6 保留前两组"
        );
        // `::1` 的前两组都是空 → 都用 0 占位（重点是不 panic、不泄露）
        assert_eq!(mask_address("::1"), "0:0:*", "以冒号开头时不应 panic");
        assert_eq!(mask_address(""), "");
        assert_eq!(mask_address("  "), "");
        // 不是 IP（主机名 / 垃圾输入）时整段遮掉，绝不原样返回
        assert_eq!(mask_address("not-an-ip"), "***");
    }

    #[test]
    fn gb_conversion_roundtrips() {
        for gb in [0.0, 1.0, 5.0, 20.0, 200.0, 1000.0, 2000.0, 1234.56] {
            let bytes = gb_to_bytes(gb).expect("合法输入");
            assert_eq!(bytes_to_gb(bytes), gb, "{gb} GB 往返后应保持不变");
        }
        assert_eq!(gb_to_bytes(1.0), Some(1_000_000_000));
        assert_eq!(bytes_to_gb(1_000_000_000_000), 1000.0);
    }

    /// 非法输入必须被拒绝，而不是悄悄变成 0 ——
    /// 额度被算成 0 会让熔断永不触发。
    #[test]
    fn gb_conversion_rejects_invalid() {
        assert!(gb_to_bytes(f64::NAN).is_none());
        assert!(gb_to_bytes(f64::INFINITY).is_none());
        assert!(gb_to_bytes(-1.0).is_none());
        assert!(gb_to_bytes(f64::MAX).is_none(), "溢出应被拒绝");
    }

    #[test]
    fn format_in_timezone_respects_utc_offsets() {
        // 2026-12-13T01:05:00Z
        let ts = chrono::DateTime::parse_from_rfc3339("2026-12-13T01:05:00Z")
            .unwrap()
            .timestamp_millis();
        assert_eq!(format_in_timezone(ts, "UTC+8"), "12/13 09:05");
        assert_eq!(format_in_timezone(ts, "UTC-5"), "12/12 20:05");
        assert_eq!(format_in_timezone(ts, "UTC+0"), "12/13 01:05");
    }

    #[test]
    fn build_timeline_slots_generates_fixed_buckets_and_handles_period_reset() {
        let hour = 3_600_000i64;
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-13T10:30:00Z")
            .unwrap()
            .timestamp_millis();
        let anchor = (now / hour) * hour;
        let samples = vec![
            crate::models::UsageSample {
                recorded_at: anchor - 3 * hour,
                used_bytes: 500,
                quota_bytes: Some(1000),
                period: "2026-11".into(),
            },
            crate::models::UsageSample {
                recorded_at: anchor - 2 * hour,
                used_bytes: 100,
                quota_bytes: Some(1000),
                period: "2026-12".into(),
            },
            crate::models::UsageSample {
                recorded_at: anchor - hour,
                used_bytes: 260,
                quota_bytes: Some(1000),
                period: "2026-12".into(),
            },
        ];
        let slots = build_timeline_slots(&samples, true, now, 480);
        assert_eq!(slots.len(), 25, "小时图应固定 25 个槽位");
        assert_eq!(slots[21].used_bytes, Some(500));
        assert_eq!(slots[21].delta_bytes, None);
        assert_eq!(slots[22].used_bytes, Some(100));
        assert_eq!(slots[22].delta_bytes, None, "跨账期不得计算增量");
        assert_eq!(slots[23].used_bytes, Some(260));
        assert_eq!(slots[23].delta_bytes, Some(160), "同账期增量应为 160");
        assert_eq!(slots[24].label, "18:00", "小时标签应按面板时区 UTC+8 显示");
        assert_eq!(slots[24].tooltip_label, "12/13 18:00", "小时悬浮标题应包含日期与整点");
    }

    #[test]
    fn build_timeline_slots_skips_delta_across_missing_slot() {
        let hour = 3_600_000i64;
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-13T10:30:00Z")
            .unwrap()
            .timestamp_millis();
        let anchor = (now / hour) * hour;
        let samples = vec![
            crate::models::UsageSample {
                recorded_at: anchor - 2 * hour,
                used_bytes: 100,
                quota_bytes: Some(1000),
                period: "2026-12".into(),
            },
            crate::models::UsageSample {
                recorded_at: anchor,
                used_bytes: 400,
                quota_bytes: Some(1000),
                period: "2026-12".into(),
            },
        ];
        let slots = build_timeline_slots(&samples, true, now, 480);
        assert_eq!(slots[23].used_bytes, None);
        assert_eq!(slots[24].used_bytes, Some(400));
        assert_eq!(slots[24].delta_bytes, None, "中间缺采样时不得把多小时差值归入单槽");
    }

    #[test]
    fn build_timeline_slots_aligns_daily_beijing_buckets() {
        // 北京时间 2026-12-13 00:00 = UTC 2026-12-12 16:00
        let bj_day_start = chrono::DateTime::parse_from_rfc3339("2026-12-12T16:00:00Z")
            .unwrap()
            .timestamp_millis();
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-13T04:00:00Z")
            .unwrap()
            .timestamp_millis();
        let samples = vec![crate::models::UsageSample {
            recorded_at: bj_day_start,
            used_bytes: 10_000,
            quota_bytes: Some(200_000),
            period: "2026-12".into(),
        }];
        let slots = build_timeline_slots(&samples, false, now, 480);
        assert_eq!(slots.len(), 31, "日图应固定 31 个槽位");
        let last = slots.last().unwrap();
        assert_eq!(last.label, "12/13", "最后一个槽位应是北京时间 12/13");
        assert_eq!(last.tooltip_label, "2026/12/13", "日图悬浮标题应含完整年月日");
        assert_eq!(last.used_bytes, Some(10_000), "北京时间日采样应落进 12/13 槽位");
    }

}
