//! Lightsail 超额流量单价表。
//!
//! 光帆的套餐额度用完后并不停机，而是按 GB 继续计费 —— 这才是真正会
//! 产生「意外账单」的地方。单价按区域差别很大（悉尼是美东的近两倍），
//! 所以必须按区域查表，不能用统一价。
//!
//! 来源：<https://docs.aws.amazon.com/lightsail/latest/userguide/amazon-lightsail-faq-data-transfer-allowance.html>
//!
//! **单价会变**。这里只作为「量级提示」，不承诺账单精确度：
//! 前端文案统一用「约」字，并且永远显示取值的区域与单价依据。

/// 光帆超额流量单价（USD / GB，十进制 GB）。
///
/// 数据来源见模块文档。表里没有的区域回落到 `DEFAULT_PRICE`，
/// 而不是返回 `None` —— 估算宁可偏保守（按全球主流价）也不要完全沉默。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct OveragePrice {
    /// USD / GB（十进制 GB，1 GB = 10^9 字节）。
    pub usd_per_gb: f64,
    /// 是否为精确匹配（`false` 表示用了兜底价）。
    pub exact: bool,
}

/// 表中未列出的区域使用此单价（AWS 多数区域的超额价为 $0.09/GB）。
const DEFAULT_PRICE: f64 = 0.09;

/// 已知区域的超额单价。
///
/// 只收录价目表上明确区分出来的区域；同价区域不重复列。
const PRICES: &[(&str, f64)] = &[
    // 亚太：香港与新加坡、首尔等均为 0.09
    ("ap-east-1", 0.09),      // 香港
    ("ap-southeast-1", 0.09), // 新加坡
    ("ap-northeast-2", 0.09), // 首尔
    ("ap-south-1", 0.09),     // 孟买
    ("ap-southeast-2", 0.17), // 悉尼
    ("ap-northeast-1", 0.14), // 东京
    ("ap-northeast-3", 0.14), // 大阪
    // 美洲
    ("us-east-1", 0.09),      // 弗吉尼亚北部
    ("us-east-2", 0.09),      // 俄亥俄
    ("us-west-2", 0.09),      // 俄勒冈
    ("ca-central-1", 0.09),   // 加拿大
    ("sa-east-1", 0.15),      // 圣保罗
    // 欧洲
    ("eu-west-1", 0.09),      // 爱尔兰
    ("eu-west-2", 0.09),      // 伦敦
    ("eu-west-3", 0.09),      // 巴黎
    ("eu-central-1", 0.09),   // 法兰克福
    ("eu-north-1", 0.09),     // 斯德哥尔摩
];

/// 查询区域的超额单价。
pub fn price_for(region: &str) -> OveragePrice {
    match PRICES.iter().find(|(name, _)| *name == region) {
        Some((_, price)) => OveragePrice {
            usd_per_gb: *price,
            exact: true,
        },
        None => OveragePrice {
            usd_per_gb: DEFAULT_PRICE,
            exact: false,
        },
    }
}

/// 一个池的超额估算。
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct OverageEstimate {
    /// 已经超出额度的字节数（未超出为 0）。
    pub over_bytes: i64,
    /// 已产生的超额费用（USD）。
    pub spent_usd: f64,
    /// 按当前速度外推到月底的预估费用（USD）。
    pub projected_usd: f64,
    /// 按当前速度外推到月底的预估用量（字节）。
    pub projected_bytes: i64,
}

impl OverageEstimate {
    /// 是否有任何超额（已发生或预估）。
    pub fn is_notable(&self) -> bool {
        self.spent_usd > 0.0 || self.projected_usd > 0.0
    }
}

/// 估算一个池在账期内的超额情况。
///
/// * `used_bytes` —— 池内已用
/// * `quota_bytes` —— 池容量
/// * `elapsed_ratio` —— 账期已过去的比例（0..=1）；`None` 表示不预测
///
/// 用「已用 / 已过比例」外推月末用量：这是线性外推，对突发流量会低估，
/// 但胜在简单可解释，而且比「只报当前值」更能提醒用户「照这个速度会超」。
pub fn estimate(
    used_bytes: i64,
    quota_bytes: i64,
    usd_per_gb: f64,
    elapsed_ratio: Option<f64>,
) -> OverageEstimate {
    if quota_bytes <= 0 {
        return OverageEstimate::default();
    }
    const GB: f64 = 1_000_000_000.0;

    let over = (used_bytes - quota_bytes).max(0);
    let spent = over as f64 / GB * usd_per_gb;

    let projected_bytes = match elapsed_ratio {
        // 账期刚开头时外推会放大噪声（用 1 小时数据推整月），
        // 所以低于 5% 时干脆不预测。
        Some(ratio) if ratio >= 0.05 => {
            let projected = (used_bytes as f64 / ratio).min(i64::MAX as f64);
            projected as i64
        }
        _ => used_bytes,
    };
    let projected_over = (projected_bytes - quota_bytes).max(0);
    let projected = projected_over as f64 / GB * usd_per_gb;

    OverageEstimate {
        over_bytes: over,
        spent_usd: spent,
        projected_usd: projected,
        projected_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GB: i64 = 1_000_000_000;

    #[test]
    fn sydney_is_pricier_than_us_east() {
        assert_eq!(price_for("ap-southeast-2").usd_per_gb, 0.17);
        assert_eq!(price_for("us-east-1").usd_per_gb, 0.09);
        assert!(price_for("ap-southeast-2").usd_per_gb > price_for("us-east-1").usd_per_gb);
    }

    #[test]
    fn unknown_region_falls_back_but_is_marked_inexact() {
        let price = price_for("ap-southeast-9");
        assert_eq!(price.usd_per_gb, DEFAULT_PRICE);
        assert!(!price.exact, "兜底价必须标记出来，文案要说「按默认价」");
        assert!(price_for("us-east-1").exact);
    }

    #[test]
    fn within_quota_costs_nothing() {
        let est = estimate(500 * GB, 1000 * GB, 0.09, Some(0.5));
        assert_eq!(est.over_bytes, 0);
        assert_eq!(est.spent_usd, 0.0);
        assert_eq!(est.projected_usd, 0.0);
        assert!(!est.is_notable());
    }

    #[test]
    fn overage_is_charged_per_gb() {
        // 池 1000 GB，用了 1200 GB → 超 200 GB × $0.09 = $18
        let est = estimate(1200 * GB, 1000 * GB, 0.09, None);
        assert_eq!(est.over_bytes, 200 * GB);
        assert!((est.spent_usd - 18.0).abs() < 1e-9, "实际 {}", est.spent_usd);
    }

    #[test]
    fn projection_extrapolates_by_elapsed_ratio() {
        // 半月用掉 1000 GB、额度 1000 GB → 月末约 2000 GB → 超 1000 GB = $90
        let est = estimate(1000 * GB, 1000 * GB, 0.09, Some(0.5));
        assert_eq!(est.over_bytes, 0, "当前还没超");
        assert_eq!(est.projected_bytes, 2000 * GB);
        assert!((est.projected_usd - 90.0).abs() < 1e-9, "实际 {}", est.projected_usd);
        assert!(est.is_notable(), "当前没超、但按速度会超，必须提示");
    }

    #[test]
    fn early_in_period_does_not_extrapolate() {
        // 账期过了 2%：用一小时数据推整月会把 50 GB 放大成 2500 GB，
        // 这种噪声必须压掉。
        let est = estimate(50 * GB, 1000 * GB, 0.09, Some(0.02));
        assert_eq!(est.projected_bytes, 50 * GB, "过早不应外推");
        assert!(!est.is_notable());
    }

    #[test]
    fn zero_quota_is_treated_as_unknown() {
        let est = estimate(500 * GB, 0, 0.09, Some(0.5));
        assert_eq!(est, OverageEstimate::default());
        assert!(!est.is_notable());
    }

    #[test]
    fn elapsed_ratio_over_one_does_not_shrink_projection() {
        let est = estimate(800 * GB, 1000 * GB, 0.09, Some(1.0));
        assert_eq!(est.projected_bytes, 800 * GB);
        assert_eq!(est.projected_usd, 0.0);
    }
}
