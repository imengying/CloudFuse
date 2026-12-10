//! # 五字段 Cron 表达式（定时开关机）
//!
//! 进阶模式下的定时开关机用五字段 Cron（分 时 日 月 周）描述。
//!
//! ## 为什么不用 croner 的时区功能
//!
//! 项目里的时区是固定偏移（`UTC+8`），不是 IANA 名称，而 croner 按
//! `chrono::TimeZone` 走。这里统一把「本地时间」当成朴素时间轴交给 croner：
//! 先把真实时刻加上偏移得到本地时间，匹配完再减回去。这样表达式里的
//! `0 0 * * *` 就是本地 00:00。

use chrono::{TimeZone, Utc};
use croner::{Cron, Direction};
use std::str::FromStr;

/// 解析并校验一个五字段 Cron 表达式。
pub fn validate(expression: &str) -> Result<(), String> {
    let trimmed = expression.trim();
    if trimmed.is_empty() {
        return Err("表达式不能为空".to_string());
    }
    let fields: Vec<&str> = trimmed.split_whitespace().collect();
    if fields.len() != 5 {
        return Err(format!(
            "需要 5 个字段（分 时 日 月 周），当前是 {} 个",
            fields.len()
        ));
    }
    Cron::from_str(trimmed).map_err(|e| format!("表达式无法解析：{e}"))?;
    Ok(())
}

/// 计算从 `now_ms` 起的下 `count` 次触发时刻（毫秒，按 `tz` 本地解释）。
pub fn next_occurrences(expression: &str, tz: &str, now_ms: i64, count: usize) -> Vec<i64> {
    let Ok(cron) = Cron::from_str(expression.trim()) else {
        return Vec::new();
    };
    let offset_ms = crate::models::utc_offset_minutes(tz) as i64 * 60_000;
    let count = count.clamp(1, 10);
    let Some(start) = Utc.timestamp_millis_opt(now_ms + offset_ms).single() else {
        return Vec::new();
    };
    cron.iter_from(start, Direction::Forward)
        .take(count)
        .map(|dt| dt.timestamp_millis() - offset_ms)
        .collect()
}

/// 判断「最近一次触发」是否落在 `now_ms` 往前的 `window_ms` 内。
///
/// 命中时返回那次触发的时刻（毫秒）。窗口比 Cron 间隔宽，是为了让一次失败
/// （网络抖动、云接口限流）能在后续几轮里补上；调用方还需结合「上次已执行
/// 时刻」去重，避免同一触发重复执行。
pub fn last_occurrence_within(
    expression: &str,
    tz: &str,
    now_ms: i64,
    window_ms: i64,
) -> Option<i64> {
    let cron = Cron::from_str(expression.trim()).ok()?;
    let offset_ms = crate::models::utc_offset_minutes(tz) as i64 * 60_000;
    let now = Utc.timestamp_millis_opt(now_ms + offset_ms).single()?;
    let previous = cron.find_previous_occurrence(&now, true).ok()?;
    let occurred_ms = previous.timestamp_millis() - offset_ms;
    let elapsed = now_ms - occurred_ms;
    if (0..=window_ms).contains(&elapsed) {
        Some(occurred_ms)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_five_fields() {
        assert!(validate("0 9 * * *").is_ok());
        assert!(validate("*/5 * * * *").is_ok());
        assert!(validate("0 9 * *").is_err());
        assert!(validate("").is_err());
        assert!(validate("nonsense here now please").is_err());
    }

    #[test]
    fn next_occurrences_respect_local_timezone() {
        // 2026-12-10T00:00:00Z == 北京时间 08:00
        let now = 1_796_860_800_000;
        let next = next_occurrences("0 9 * * *", "UTC+8", now, 3);
        assert_eq!(next.len(), 3);
        // 第一次应是北京时间 09:00 == UTC 01:00
        assert_eq!(next[0], 1_796_864_400_000);
        // 间隔 24 小时
        assert_eq!(next[1] - next[0], 86_400_000);
    }

    #[test]
    fn last_occurrence_within_window() {
        // 北京时间 09:05，表达式 09:00 → 5 分钟前触发
        let now = 1_796_864_400_000 + 5 * 60_000;
        let hit = last_occurrence_within("0 9 * * *", "UTC+8", now, 10 * 60_000);
        assert_eq!(hit, Some(1_796_864_400_000));

        // 窗口收窄到 4 分钟 → 不再命中
        assert!(last_occurrence_within("0 9 * * *", "UTC+8", now, 4 * 60_000).is_none());
    }

    #[test]
    fn invalid_expression_yields_none() {
        assert!(last_occurrence_within("bogus", "UTC+8", 1_796_864_400_000, 600_000).is_none());
        assert!(next_occurrences("bogus", "UTC+8", 1_796_864_400_000, 3).is_empty());
    }
}
