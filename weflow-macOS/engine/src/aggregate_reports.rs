use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

use chrono::{Datelike, FixedOffset, NaiveDate, Timelike};
use serde_json::{json, Value};

use crate::aggregate::{
    clamp_chars, clamp_display_name, clamp_id, collect_group_mentions, detect_exact_year,
    extract_phrases, find_heatmap_peak, fixed_offset, is_night_hour, longest_consecutive_streak,
    valid_report_dt, ReplyAcc, TargetConv,
};
use crate::media::{EmojiResolveHint, EmoticonPreviewResolver};
use crate::vault::StoredAccount;
use crate::wcdb::{
    clean_account_subject_id, extract_emoji_xml_meta, extract_xml_attr, extract_xml_text,
    extract_xml_text_ci, find_ascii_ci, is_self_sns_user, md5_hex, read_contacts_all,
    read_sns_detailed_report, AccountDbLayout, ParsedMessage, AGGREGATE_CATEGORY_IDS,
};

const GROUP_BURST_GAP_MS: i64 = 30 * 60 * 1000;
const SESSION_GAP_MS: i64 = 5 * 60 * 1000;
const FAST_REPLY_MS: i64 = 5 * 60 * 1000;

fn period_fields(
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> (Option<i32>, bool) {
    let all_time = from_unix_ms.is_none() && to_unix_ms.is_none();
    let year = detect_exact_year(from_unix_ms, to_unix_ms, utc_offset);
    (year, all_time)
}

fn fill_months(year: Option<i32>, observed: &BTreeSet<String>) -> Vec<String> {
    if let Some(y) = year {
        return (1..=12).map(|m| format!("{y:04}-{m:02}")).collect();
    }
    let (Some(first), Some(last)) = (observed.first(), observed.last()) else {
        return Vec::new();
    };
    let parse_ym = |s: &str| -> Option<(i32, u32)> {
        let (ys, ms) = s.split_once('-')?;
        Some((ys.parse().ok()?, ms.parse().ok()?))
    };
    let (Some((mut cy, mut cm)), Some((ey, em))) = (parse_ym(first), parse_ym(last)) else {
        return observed.iter().cloned().collect();
    };
    let mut out = Vec::new();
    while (cy, cm) <= (ey, em) && out.len() < 1200 {
        out.push(format!("{cy:04}-{cm:02}"));
        if cm == 12 {
            cy += 1;
            cm = 1;
        } else {
            cm += 1;
        }
    }
    out
}

fn categories_json(counts: &HashMap<&'static str, u64>) -> Vec<Value> {
    AGGREGATE_CATEGORY_IDS
        .iter()
        .map(|&cat| {
            json!({
                "category": cat,
                "messages": counts.get(cat).copied().unwrap_or(0),
            })
        })
        .collect()
}

fn heatmap_json(grid: &[[u64; 24]; 7]) -> Value {
    json!({
        "weekday_hour_counts": grid,
        "peak": find_heatmap_peak(grid),
    })
}

fn phrases_json(items: Vec<(String, u64)>) -> Vec<Value> {
    items
        .into_iter()
        .map(|(text, count)| json!({ "text": text, "count": count }))
        .collect()
}

fn failure_reasons(failed: u64) -> Option<Value> {
    if failed > 0 {
        Some(json!([{ "code": "NATIVE_QUERY_SOURCE_UNAVAILABLE", "count": failed }]))
    } else {
        None
    }
}

fn is_work_hour(wd: usize, hour: u32) -> bool {
    wd < 5 && (9..19).contains(&hour)
}

fn is_weekend(wd: usize) -> bool {
    wd >= 5
}

fn safe_ratio(num: u64, den: u64) -> f64 {
    if den == 0 {
        0.0
    } else {
        (num as f64 / den as f64).clamp(0.0, 1.0)
    }
}

fn is_group_id(id: &str) -> bool {
    id.ends_with("@chatroom") || id.ends_with("@im.chatroom")
}

fn is_enterprise_id(id: &str, enterprise_set: &HashSet<String>) -> bool {
    id.ends_with("@openim") || id.ends_with("@im.chatroom") || enterprise_set.contains(id)
}

fn parse_cny_cents(raw: &str) -> Option<u64> {
    let mut cleaned = String::new();
    let mut seen_dot = false;
    for ch in raw.chars() {
        if ch.is_ascii_digit() {
            cleaned.push(ch);
        } else if ch == '.' && !seen_dot {
            cleaned.push('.');
            seen_dot = true;
        }
    }
    if cleaned.is_empty() || cleaned == "." {
        return None;
    }
    let val: f64 = cleaned.parse().ok()?;
    if !val.is_finite() || val <= 0.0 || val > 100_000_000.0 {
        return None;
    }
    Some((val * 100.0).round() as u64)
}

pub(crate) fn extract_domain(url: &str) -> Option<String> {
    let trimmed = url.trim();
    let after_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let host_part = after_scheme
        .split(['/', '?', '#', ':'])
        .next()?
        .trim()
        .to_ascii_lowercase();
    let host = host_part.strip_prefix("www.").unwrap_or(&host_part);
    if host.is_empty() || !host.contains('.') || host.contains(' ') {
        return None;
    }
    Some(clamp_chars(host, 120))
}

pub(crate) fn classify_platform(domain: &str) -> &'static str {
    if domain.contains("mp.weixin.qq.com") || domain.contains("weixin.qq.com") {
        "微信公众号"
    } else if domain.contains("bilibili.com") || domain.contains("b23.tv") {
        "哔哩哔哩"
    } else if domain.contains("xiaohongshu.com") || domain.contains("xhslink.com") {
        "小红书"
    } else if domain.contains("douyin.com") || domain.contains("iesdouyin.com") {
        "抖音"
    } else if domain.contains("music.163.com") {
        "网易云音乐"
    } else if domain.contains("y.qq.com") {
        "QQ 音乐"
    } else if domain.contains("zhihu.com") {
        "知乎"
    } else if domain.contains("weibo.com") || domain.contains("weibo.cn") {
        "微博"
    } else if domain.contains("github.com") {
        "GitHub"
    } else if domain.contains("youtube.com") || domain.contains("youtu.be") {
        "YouTube"
    } else if domain.contains("taobao.com") || domain.contains("tb.cn") || domain.contains("tmall.com") {
        "淘宝 / 天猫"
    } else if domain.contains("jd.com") || domain.contains("3.cn") {
        "京东"
    } else if domain.contains("meituan.com") || domain.contains("dpurl.cn") || domain.contains("dianping.com") {
        "美团 / 大众点评"
    } else if domain.contains("douban.com") {
        "豆瓣"
    } else if domain.contains("kuaishou.com") {
        "快手"
    } else {
        "网页链接"
    }
}

fn extract_file_extension(file_name: &str) -> String {
    let trimmed = file_name.trim();
    if let Some((_, ext)) = trimmed.rsplit_once('.') {
        let low = ext.trim().to_ascii_lowercase();
        if !low.is_empty() && low.len() <= 12 && low.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return low;
        }
    }
    "other".to_string()
}

fn date_string(off: FixedOffset, ts_ms: i64) -> Option<String> {
    valid_report_dt(off, ts_ms).map(|dt| dt.date_naive().format("%Y-%m-%d").to_string())
}

fn compute_longest_gap(dates: &BTreeSet<NaiveDate>) -> Option<Value> {
    let list: Vec<NaiveDate> = dates.iter().copied().collect();
    if list.len() < 2 {
        return None;
    }
    let mut best_days = 0i64;
    let mut best_start = list[0];
    let mut best_end = list[1];
    for w in list.windows(2) {
        let diff = (w[1] - w[0]).num_days();
        if diff > best_days {
            best_days = diff;
            best_start = w[0];
            best_end = w[1];
        }
    }
    if best_days <= 1 {
        return None;
    }
    Some(json!({
        "days": best_days as u64,
        "start_date": best_start.format("%Y-%m-%d").to_string(),
        "end_date": best_end.format("%Y-%m-%d").to_string(),
    }))
}

fn count_words(text: &str) -> u64 {
    text.chars().filter(|c| !c.is_whitespace()).count() as u64
}

fn is_effective_phrase(m: &ParsedMessage) -> bool {
    m.export_kind == "text" && !m.text.trim().is_empty() && !m.text.trim().starts_with('[') && !m.text.trim().starts_with('<')
}

/* -------------------------------------------------------------------------- */
/* 1. 单群年度报告 (alpha-group-annual-v1)                                     */
/* -------------------------------------------------------------------------- */

#[allow(clippy::too_many_arguments)]
pub(crate) fn serialize_group_annual_report(
    conv_id: &str,
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
    my_subject_id: &str,
    my_display_name: &str,
    sender_names: &HashMap<String, String>,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);
    let conv_name = per_conv
        .first()
        .map(|(c, _)| c.display_name.clone())
        .unwrap_or_else(|| conv_id.to_string());

    let (msgs, failed) = match per_conv.first() {
        Some((_, Ok(list))) => (list.as_slice(), 0u64),
        Some((_, Err(_))) => (&[][..], 1u64),
        None => (&[][..], 0u64),
    };

    #[derive(Default)]
    struct SenderAcc {
        messages: u64,
        is_self: bool,
        days: HashSet<NaiveDate>,
        night_messages: u64,
        emoji_count: u64,
        image_count: u64,
        red_packet_count: u64,
        topic_starts: u64,
    }

    let clean_my = clean_account_subject_id(my_subject_id);
    let mut senders: HashMap<String, SenderAcc> = HashMap::new();
    let mut cat_counts: HashMap<&'static str, u64> = HashMap::new();
    let mut grid = [[0u64; 24]; 7];
    let mut month_totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut month_keys: BTreeSet<String> = BTreeSet::new();
    let mut active_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut daily_totals: BTreeMap<String, (u64, HashMap<String, u64>)> = BTreeMap::new();

    let mut total_messages = 0u64;
    let mut my_messages = 0u64;
    let mut total_night = 0u64;
    let mut total_bursts = 0u64;
    let mut first_ms: Option<i64> = None;
    let mut last_ms: Option<i64> = None;

    let mut group_texts: Vec<&str> = Vec::new();
    let mut my_texts: Vec<&str> = Vec::new();
    let mut prev_ts: Option<i64> = None;

    // Repeater tracking: consecutive identical short texts
    let mut cur_repeat_text: Option<&str> = None;
    let mut cur_repeat_len = 0u64;
    let mut cur_repeat_senders: HashMap<String, u64> = HashMap::new();
    let mut repeat_stats: HashMap<String, (u64, u64, HashMap<String, u64>)> = HashMap::new(); // text -> (max_chain, total_repeats, sender_counts)

    let mut flush_repeat = |txt: Option<&str>, len: u64, snds: &mut HashMap<String, u64>| {
        if let Some(t) = txt {
            if len >= 2 {
                let entry = repeat_stats
                    .entry(clamp_chars(t, 120))
                    .or_insert_with(|| (0, 0, HashMap::new()));
                entry.0 = entry.0.max(len);
                entry.1 += len;
                for (sid, cnt) in snds.drain() {
                    *entry.2.entry(sid).or_insert(0) += cnt;
                }
            } else {
                snds.clear();
            }
        }
    };

    for m in msgs {
        if m.is_system {
            continue;
        }
        total_messages += 1;
        let is_self = m.direction == 2
            || (!clean_my.is_empty()
                && clean_account_subject_id(&m.sender_id).eq_ignore_ascii_case(&clean_my));
        if is_self {
            my_messages += 1;
        }
        let sender_key = if !m.sender_id.trim().is_empty() {
            clamp_id(m.sender_id.trim())
        } else if is_self && !my_subject_id.trim().is_empty() {
            clamp_id(my_subject_id.trim())
        } else {
            "unknown".to_string()
        };

        let s_acc = senders.entry(sender_key.clone()).or_default();
        s_acc.messages += 1;
        s_acc.is_self |= is_self;
        *cat_counts.entry(m.aggregate_category).or_insert(0) += 1;
        match m.aggregate_category {
            "emoji" => s_acc.emoji_count += 1,
            "image" => s_acc.image_count += 1,
            "red_packet" => s_acc.red_packet_count += 1,
            _ => {}
        }

        if m.sent_at_unix_ms > 0 {
            first_ms = Some(first_ms.map_or(m.sent_at_unix_ms, |v| v.min(m.sent_at_unix_ms)));
            last_ms = Some(last_ms.map_or(m.sent_at_unix_ms, |v| v.max(m.sent_at_unix_ms)));
            if prev_ts.map_or(true, |p| m.sent_at_unix_ms - p > GROUP_BURST_GAP_MS) {
                s_acc.topic_starts += 1;
                total_bursts += 1;
            }
            prev_ts = Some(m.sent_at_unix_ms);

            if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                let h = dt.hour();
                let wd = dt.weekday().num_days_from_monday() as usize;
                grid[wd][h as usize] += 1;
                if is_night_hour(h) {
                    total_night += 1;
                    s_acc.night_messages += 1;
                }
                let ym = dt.format("%Y-%m").to_string();
                month_keys.insert(ym.clone());
                let me = month_totals.entry(ym).or_insert((0, 0));
                me.0 += 1;
                if is_self {
                    me.1 += 1;
                }
                let d = dt.date_naive();
                active_dates.insert(d);
                s_acc.days.insert(d);
                let ds = d.format("%Y-%m-%d").to_string();
                let de = daily_totals.entry(ds).or_insert_with(|| (0, HashMap::new()));
                de.0 += 1;
                *de.1.entry(sender_key.clone()).or_insert(0) += 1;
            }
        }

        if is_effective_phrase(m) {
            let trimmed = m.text.trim();
            group_texts.push(trimmed);
            if is_self {
                my_texts.push(trimmed);
            }
            let char_len = trimmed.chars().count();
            if char_len >= 2 && char_len <= 40 {
                if cur_repeat_text == Some(trimmed) {
                    cur_repeat_len += 1;
                    *cur_repeat_senders.entry(sender_key.clone()).or_insert(0) += 1;
                } else {
                    flush_repeat(cur_repeat_text, cur_repeat_len, &mut cur_repeat_senders);
                    cur_repeat_text = Some(trimmed);
                    cur_repeat_len = 1;
                    *cur_repeat_senders.entry(sender_key.clone()).or_insert(0) += 1;
                }
            } else {
                flush_repeat(cur_repeat_text, cur_repeat_len, &mut cur_repeat_senders);
                cur_repeat_text = None;
                cur_repeat_len = 0;
            }
        } else {
            flush_repeat(cur_repeat_text, cur_repeat_len, &mut cur_repeat_senders);
            cur_repeat_text = None;
            cur_repeat_len = 0;
        }
    }
    flush_repeat(cur_repeat_text, cur_repeat_len, &mut cur_repeat_senders);

    let mut ranked_senders: Vec<(String, SenderAcc)> = senders.into_iter().collect();
    ranked_senders.sort_by(|a, b| b.1.messages.cmp(&a.1.messages).then_with(|| a.0.cmp(&b.0)));

    let distinct_senders = ranked_senders.len() as u64;
    let my_rank = ranked_senders
        .iter()
        .position(|(_, acc)| acc.is_self)
        .map(|i| (i + 1) as u64);

    let resolve_sender_label = |sid: &str| -> Option<String> {
        sender_names
            .get(sid)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != sid)
            .map(|s| clamp_chars(s, 120))
    };

    let night_owl = ranked_senders
        .iter()
        .filter(|(_, a)| a.night_messages > 0)
        .max_by(|a, b| a.1.night_messages.cmp(&b.1.night_messages))
        .map(|(sid, a)| {
            let mut obj = json!({
                "sender_id": sid,
                "messages": a.night_messages,
                "total_night_messages": total_night,
            });
            if let Some(dn) = resolve_sender_label(sid) {
                obj["display_name"] = json!(dn);
            }
            obj
        });

    let topic_starter = ranked_senders
        .iter()
        .filter(|(_, a)| a.topic_starts > 0)
        .max_by(|a, b| a.1.topic_starts.cmp(&b.1.topic_starts))
        .map(|(sid, a)| {
            let mut obj = json!({
                "sender_id": sid,
                "starts": a.topic_starts,
                "total_bursts": total_bursts,
            });
            if let Some(dn) = resolve_sender_label(sid) {
                obj["display_name"] = json!(dn);
            }
            obj
        });

    let emoji_king = ranked_senders
        .iter()
        .filter(|(_, a)| a.emoji_count > 0)
        .max_by(|a, b| a.1.emoji_count.cmp(&b.1.emoji_count))
        .map(|(sid, a)| {
            let mut obj = json!({ "sender_id": sid, "count": a.emoji_count });
            if let Some(dn) = resolve_sender_label(sid) {
                obj["display_name"] = json!(dn);
            }
            obj
        });

    let red_packet_king = ranked_senders
        .iter()
        .filter(|(_, a)| a.red_packet_count > 0)
        .max_by(|a, b| a.1.red_packet_count.cmp(&b.1.red_packet_count))
        .map(|(sid, a)| {
            let mut obj = json!({ "sender_id": sid, "count": a.red_packet_count });
            if let Some(dn) = resolve_sender_label(sid) {
                obj["display_name"] = json!(dn);
            }
            obj
        });

    let top_senders_json: Vec<Value> = ranked_senders
        .iter()
        .take(20)
        .map(|(sid, a)| {
            let mut obj = json!({
                "sender_id": sid,
                "messages": a.messages,
                "is_self": a.is_self,
                "share": safe_ratio(a.messages, total_messages),
                "active_days": a.days.len() as u64,
                "night_messages": a.night_messages,
                "emoji_count": a.emoji_count,
                "image_count": a.image_count,
                "red_packet_count": a.red_packet_count,
            });
            if let Some(dn) = resolve_sender_label(sid) {
                obj["display_name"] = json!(dn);
            }
            obj
        })
        .collect();

    let busiest_day = daily_totals
        .into_iter()
        .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| b.0.cmp(&a.0)))
        .map(|(date, (messages, snds))| {
            let top = snds.into_iter().max_by(|a, b| a.1.cmp(&b.1));
            json!({
                "date": date,
                "messages": messages,
                "top_sender_id": top.as_ref().map(|(s, _)| s.clone()),
                "top_sender_messages": top.map(|(_, c)| c).unwrap_or(0),
            })
        });

    let streak = longest_consecutive_streak(&active_dates).map(|(days, start_date, end_date)| {
        json!({ "days": days as u64, "start_date": start_date, "end_date": end_date })
    });

    let repeater = repeat_stats
        .into_iter()
        .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| a.1 .1.cmp(&b.1 .1)))
        .map(|(text, (max_chain, total_repeats, snds))| {
            let top = snds.into_iter().max_by(|a, b| a.1.cmp(&b.1));
            json!({
                "text": text,
                "max_chain": max_chain,
                "total_repeats": total_repeats,
                "top_repeater_id": top.as_ref().map(|(s, _)| s.clone()),
                "top_repeater_count": top.map(|(_, c)| c).unwrap_or(0),
            })
        });

    let found_mentions = collect_group_mentions(conv_id, msgs, my_subject_id, my_display_name);
    let mut mentions_to_me = 0u64;
    let mut mentions_all = 0u64;
    let mut mentioners: HashMap<String, u64> = HashMap::new();
    for item in found_mentions {
        if item.is_all {
            mentions_all += 1;
        } else {
            mentions_to_me += 1;
        }
        if !item.sender_id.is_empty() {
            *mentioners.entry(item.sender_id).or_insert(0) += 1;
        }
    }
    let top_mentioner = mentioners.into_iter().max_by(|a, b| a.1.cmp(&b.1));

    let monthly: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| {
            let (total, mine) = month_totals.get(&m).copied().unwrap_or((0, 0));
            json!({ "month": m, "total": total, "mine": mine })
        })
        .collect();

    let mut report = json!({
        "algorithm_version": "alpha-group-annual-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "conversation_id": clamp_id(conv_id),
        "display_name": clamp_display_name(&conv_name),
        "conversations_failed": failed,
        "truncated": failed > 0,
        "overview": {
            "total_messages": total_messages,
            "my_messages": my_messages,
            "my_share": safe_ratio(my_messages, total_messages),
            "my_rank": my_rank,
            "active_days": active_dates.len() as u64,
            "distinct_senders": distinct_senders,
            "first_message_unix_ms": first_ms,
            "last_message_unix_ms": last_ms,
            "categories": categories_json(&cat_counts),
        },
        "top_senders": top_senders_json,
        "heatmap": heatmap_json(&grid),
        "monthly": monthly,
        "busiest_day": busiest_day,
        "streak": streak,
        "personas": {
            "night_owl": night_owl,
            "topic_starter": topic_starter,
            "emoji_king": emoji_king,
            "red_packet_king": red_packet_king,
        },
        "repeater": repeater,
        "mentions": {
            "mentions_to_me": mentions_to_me,
            "mentions_all": mentions_all,
            "top_mentioner_id": top_mentioner.as_ref().map(|(s, _)| s.clone()),
            "top_mentioner_count": top_mentioner.map(|(_, c)| c).unwrap_or(0),
        },
        "phrases": phrases_json(extract_phrases(&group_texts, 24)),
        "my_phrases": phrases_json(extract_phrases(&my_texts, 12)),
    });
    if let Some(r) = failure_reasons(failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 2. 全群聊年度报告 (alpha-groups-annual-v1)                                  */
/* -------------------------------------------------------------------------- */

pub(crate) fn serialize_groups_annual_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
    my_subject_id: &str,
    my_display_name: &str,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);
    let clean_my = clean_account_subject_id(my_subject_id);

    let mut groups_analyzed = 0u64;
    let mut active_groups = 0u64;
    let mut convs_failed = 0u64;
    let mut total_messages = 0u64;
    let mut my_messages = 0u64;
    let mut first_ms: Option<i64> = None;
    let mut last_ms: Option<i64> = None;
    let mut workday_messages = 0u64;
    let mut offhours_messages = 0u64;
    let mut active_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut cat_counts: HashMap<&'static str, u64> = HashMap::new();
    let mut grid = [[0u64; 24]; 7];
    let mut month_totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut month_keys: BTreeSet<String> = BTreeSet::new();
    let mut daily_totals: BTreeMap<String, (u64, HashMap<String, (String, u64)>)> = BTreeMap::new();
    let mut my_texts: Vec<&str> = Vec::new();

    let mut mention_total = 0u64;
    let mut mention_all_total = 0u64;
    let mut mention_groups: Vec<Value> = Vec::new();
    let mut mention_senders: HashMap<String, u64> = HashMap::new();

    #[derive(Clone)]
    struct GroupRow {
        id: String,
        name: String,
        messages: u64,
        mine: u64,
        active_days: u64,
        distinct_senders: u64,
        my_rank: Option<u64>,
        workday_share: f64,
    }
    let mut rows: Vec<GroupRow> = Vec::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        groups_analyzed += 1;
        let mut g_total = 0u64;
        let mut g_mine = 0u64;
        let mut g_workday = 0u64;
        let mut g_days: HashSet<NaiveDate> = HashSet::new();
        let mut g_senders: HashMap<String, (u64, bool)> = HashMap::new();

        for m in msgs {
            if m.is_system {
                continue;
            }
            g_total += 1;
            total_messages += 1;
            let is_self = m.direction == 2
                || (!clean_my.is_empty()
                    && clean_account_subject_id(&m.sender_id).eq_ignore_ascii_case(&clean_my));
            if is_self {
                g_mine += 1;
                my_messages += 1;
                if is_effective_phrase(m) {
                    my_texts.push(m.text.trim());
                }
            }
            let sid = if !m.sender_id.is_empty() {
                clamp_id(&m.sender_id)
            } else if is_self && !my_subject_id.is_empty() {
                clamp_id(my_subject_id)
            } else {
                "unknown".to_string()
            };
            let se = g_senders.entry(sid).or_insert((0, false));
            se.0 += 1;
            se.1 |= is_self;
            *cat_counts.entry(m.aggregate_category).or_insert(0) += 1;

            if m.sent_at_unix_ms > 0 {
                first_ms = Some(first_ms.map_or(m.sent_at_unix_ms, |v| v.min(m.sent_at_unix_ms)));
                last_ms = Some(last_ms.map_or(m.sent_at_unix_ms, |v| v.max(m.sent_at_unix_ms)));
                if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                    let h = dt.hour();
                    let wd = dt.weekday().num_days_from_monday() as usize;
                    grid[wd][h as usize] += 1;
                    if is_work_hour(wd, h) {
                        g_workday += 1;
                        workday_messages += 1;
                    } else {
                        offhours_messages += 1;
                    }
                    let ym = dt.format("%Y-%m").to_string();
                    month_keys.insert(ym.clone());
                    let me = month_totals.entry(ym).or_insert((0, 0));
                    me.0 += 1;
                    if is_self {
                        me.1 += 1;
                    }
                    let d = dt.date_naive();
                    active_dates.insert(d);
                    g_days.insert(d);
                    let ds = d.format("%Y-%m-%d").to_string();
                    let de = daily_totals.entry(ds).or_insert_with(|| (0, HashMap::new()));
                    de.0 += 1;
                    let ge = de
                        .1
                        .entry(conv.id.clone())
                        .or_insert_with(|| (conv.display_name.clone(), 0));
                    ge.1 += 1;
                }
            }
        }

        if g_total > 0 {
            active_groups += 1;
            let mut s_list: Vec<(String, u64, bool)> = g_senders
                .into_iter()
                .map(|(k, (c, s))| (k, c, s))
                .collect();
            s_list.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let my_rank = s_list.iter().position(|(_, _, s)| *s).map(|i| (i + 1) as u64);
            rows.push(GroupRow {
                id: clamp_id(&conv.id),
                name: conv.display_name.clone(),
                messages: g_total,
                mine: g_mine,
                active_days: g_days.len() as u64,
                distinct_senders: s_list.len() as u64,
                my_rank,
                workday_share: safe_ratio(g_workday, g_total),
            });
        }

        let found = collect_group_mentions(&conv.id, msgs, my_subject_id, my_display_name);
        if !found.is_empty() {
            let mut gm = 0u64;
            let mut ga = 0u64;
            for item in found {
                if item.is_all {
                    ga += 1;
                    mention_all_total += 1;
                } else {
                    gm += 1;
                    mention_total += 1;
                }
                if !item.sender_id.is_empty() {
                    *mention_senders.entry(item.sender_id).or_insert(0) += 1;
                }
            }
            mention_groups.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "mentions": gm,
                "mentions_all": ga,
            }));
        }
    }

    let row_to_json = |r: &GroupRow| {
        json!({
            "conversation_id": r.id,
            "display_name": r.name,
            "messages": r.messages,
            "mine": r.mine,
            "active_days": r.active_days,
            "distinct_senders": r.distinct_senders,
            "my_rank": r.my_rank,
            "workday_share": r.workday_share,
        })
    };

    let mut top_groups = rows.clone();
    top_groups.sort_by(|a, b| b.messages.cmp(&a.messages));
    let top_groups_json: Vec<Value> = top_groups.iter().take(15).map(row_to_json).collect();

    let mut most_spoken: Vec<GroupRow> = rows.iter().filter(|r| r.mine > 0).cloned().collect();
    most_spoken.sort_by(|a, b| b.mine.cmp(&a.mine));
    let most_spoken_json: Vec<Value> = most_spoken.iter().take(10).map(row_to_json).collect();

    let mut lurkers: Vec<GroupRow> = rows.into_iter().filter(|r| r.messages >= 50).collect();
    lurkers.sort_by(|a, b| {
        safe_ratio(a.mine, a.messages)
            .partial_cmp(&safe_ratio(b.mine, b.messages))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| b.messages.cmp(&a.messages))
    });
    let lurkers_json: Vec<Value> = lurkers.iter().take(10).map(row_to_json).collect();

    mention_groups.sort_by(|a, b| {
        let sa = a["mentions"].as_u64().unwrap_or(0) + a["mentions_all"].as_u64().unwrap_or(0);
        let sb = b["mentions"].as_u64().unwrap_or(0) + b["mentions_all"].as_u64().unwrap_or(0);
        sb.cmp(&sa)
    });
    mention_groups.truncate(10);

    let mut top_mention_senders: Vec<(String, u64)> = mention_senders.into_iter().collect();
    top_mention_senders.sort_by(|a, b| b.1.cmp(&a.1));
    top_mention_senders.truncate(10);
    let top_mention_senders_json: Vec<Value> = top_mention_senders
        .into_iter()
        .map(|(sender_id, count)| json!({ "sender_id": sender_id, "count": count }))
        .collect();

    let busiest_day = daily_totals
        .into_iter()
        .max_by(|a, b| a.1 .0.cmp(&b.1 .0).then_with(|| b.0.cmp(&a.0)))
        .map(|(date, (messages, gs))| {
            let top = gs
                .into_iter()
                .max_by(|a, b| a.1 .1.cmp(&b.1 .1))
                .map(|(id, (name, cnt))| json!({ "conversation_id": clamp_id(&id), "display_name": name, "messages": cnt }));
            json!({ "date": date, "messages": messages, "top_group": top })
        });

    let monthly: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| {
            let (total, mine) = month_totals.get(&m).copied().unwrap_or((0, 0));
            json!({ "month": m, "total": total, "mine": mine })
        })
        .collect();

    let mut report = json!({
        "algorithm_version": "alpha-groups-annual-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "overview": {
            "groups_analyzed": groups_analyzed,
            "active_groups": active_groups,
            "conversations_failed": convs_failed,
            "truncated": convs_failed > 0,
            "total_messages": total_messages,
            "my_messages": my_messages,
            "my_share": safe_ratio(my_messages, total_messages),
            "active_days": active_dates.len() as u64,
            "first_message_unix_ms": first_ms,
            "last_message_unix_ms": last_ms,
            "categories": categories_json(&cat_counts),
        },
        "top_groups": top_groups_json,
        "most_spoken_groups": most_spoken_json,
        "lurker_groups": lurkers_json,
        "mentions": {
            "mention_total": mention_total,
            "mention_all_total": mention_all_total,
            "top_groups": mention_groups,
            "top_senders": top_mention_senders_json,
        },
        "rhythm": {
            "heatmap": heatmap_json(&grid),
            "monthly": monthly,
            "workday_messages": workday_messages,
            "offhours_messages": offhours_messages,
            "busiest_day": busiest_day,
        },
        "my_phrases": phrases_json(extract_phrases(&my_texts, 16)),
    });
    if let Some(r) = failure_reasons(convs_failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 3. 朋友圈年度报告 (alpha-moments-v1)                                        */
/* -------------------------------------------------------------------------- */

pub(crate) fn serialize_moments_report(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap: &Path,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);

    let Some(data) = read_sns_detailed_report(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snap),
        &acc.subject_id,
        from_unix_ms,
        to_unix_ms,
    ) else {
        let grid = [[0u64; 24]; 7];
        let monthly: Vec<Value> = fill_months(year, &BTreeSet::new())
            .into_iter()
            .map(|m| json!({ "month": m, "posts": 0 }))
            .collect();
        let report = json!({
            "algorithm_version": "alpha-moments-v1",
            "utc_offset_minutes": utc_offset,
            "from_unix_ms": from_unix_ms,
            "to_unix_ms": to_unix_ms,
            "year": year,
            "all_time": all_time,
            "status": "unavailable",
            "overview": {
                "total_posts": 0,
                "active_days": 0,
                "first_post_unix_ms": Value::Null,
                "last_post_unix_ms": Value::Null,
                "night_posts": 0,
                "with_location_posts": 0,
                "total_chars": 0,
                "avg_chars": 0.0,
                "longest_gap": Value::Null,
            },
            "post_types": [],
            "heatmap": heatmap_json(&grid),
            "monthly": monthly,
            "busiest_month": Value::Null,
            "locations": [],
            "phrases": [],
            "interactions": {
                "available": false,
                "likes_received": 0,
                "comments_received": 0,
                "likes_given": 0,
                "comments_given": 0,
                "top_likers": [],
                "top_commenters": [],
                "top_liked_authors": [],
            },
            "highlights": { "first_post": Value::Null, "longest_post": Value::Null },
        });
        return serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID");
    };

    let mut type_counts: BTreeMap<u32, u64> = BTreeMap::new();
    let mut grid = [[0u64; 24]; 7];
    let mut month_counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut month_keys: BTreeSet<String> = BTreeSet::new();
    let mut active_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut locations: HashMap<String, u64> = HashMap::new();
    let mut captions: Vec<&str> = Vec::new();

    let mut night_posts = 0u64;
    let mut with_location_posts = 0u64;
    let mut total_chars = 0u64;
    let mut first_ms: Option<i64> = None;
    let mut last_ms: Option<i64> = None;
    let mut first_post_val: Option<Value> = None;
    let mut longest_post_len = 0u64;
    let mut longest_post_val: Option<Value> = None;

    for post in &data.posts {
        *type_counts.entry(post.content_type).or_insert(0) += 1;
        let ms = post.sent_at_unix_ms;
        if ms > 0 {
            first_ms = Some(first_ms.map_or(ms, |v| v.min(ms)));
            last_ms = Some(last_ms.map_or(ms, |v| v.max(ms)));
            if let Some(dt) = valid_report_dt(off, ms) {
                let h = dt.hour();
                let wd = dt.weekday().num_days_from_monday() as usize;
                grid[wd][h as usize] += 1;
                if is_night_hour(h) {
                    night_posts += 1;
                }
                let ym = dt.format("%Y-%m").to_string();
                month_keys.insert(ym.clone());
                *month_counts.entry(ym).or_insert(0) += 1;
                active_dates.insert(dt.date_naive());
            }
        }
        let loc_t = post.location.trim();
        if !loc_t.is_empty() {
            with_location_posts += 1;
            *locations.entry(clamp_chars(loc_t, 120)).or_insert(0) += 1;
        }
        let cap_t = post.caption.trim();
        let cap_len = count_words(cap_t);
        total_chars += cap_len;
        if !cap_t.is_empty() {
            captions.push(cap_t);
        }
        if first_post_val.is_none() {
            if let Some(ds) = date_string(off, ms) {
                first_post_val = Some(json!({
                    "date": ds,
                    "content_type": post.content_type,
                    "snippet": clamp_chars(cap_t, 200),
                    "location": clamp_chars(loc_t, 160),
                }));
            }
        }
        if cap_len > longest_post_len {
            if let Some(ds) = date_string(off, ms) {
                longest_post_len = cap_len;
                longest_post_val = Some(json!({
                    "date": ds,
                    "content_type": post.content_type,
                    "snippet": clamp_chars(cap_t, 200),
                    "location": clamp_chars(loc_t, 160),
                }));
            }
        }
    }

    let total_posts = data.posts.len() as u64;
    let avg_chars = if total_posts > 0 {
        total_chars as f64 / total_posts as f64
    } else {
        0.0
    };
    let busiest_month = month_counts
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
        .map(|(m, &posts)| json!({ "month": m, "posts": posts }));
    let monthly: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| json!({ "month": m, "posts": month_counts.get(&m).copied().unwrap_or(0) }))
        .collect();
    let post_types: Vec<Value> = type_counts
        .into_iter()
        .map(|(content_type, count)| json!({ "content_type": content_type, "count": count }))
        .collect();
    let mut loc_rows: Vec<(String, u64)> = locations.into_iter().collect();
    loc_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    loc_rows.truncate(15);
    let loc_json: Vec<Value> = loc_rows
        .into_iter()
        .map(|(label, count)| json!({ "label": label, "count": count }))
        .collect();

    let ranked_to_json = |items: Vec<(String, u64)>| -> Vec<Value> {
        items
            .into_iter()
            .map(|(u, c)| json!({ "username": clamp_id(&u), "count": c }))
            .collect()
    };

    let report = json!({
        "algorithm_version": "alpha-moments-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "status": "ok",
        "overview": {
            "total_posts": total_posts,
            "active_days": active_dates.len() as u64,
            "first_post_unix_ms": first_ms,
            "last_post_unix_ms": last_ms,
            "night_posts": night_posts,
            "with_location_posts": with_location_posts,
            "total_chars": total_chars,
            "avg_chars": avg_chars,
            "longest_gap": compute_longest_gap(&active_dates),
        },
        "post_types": post_types,
        "heatmap": heatmap_json(&grid),
        "monthly": monthly,
        "busiest_month": busiest_month,
        "locations": loc_json,
        "phrases": phrases_json(extract_phrases(&captions, 24)),
        "interactions": {
            "available": data.interactions_available,
            "likes_received": data.likes_received,
            "comments_received": data.comments_received,
            "likes_given": data.likes_given,
            "comments_given": data.comments_given,
            "top_likers": ranked_to_json(data.top_likers),
            "top_commenters": ranked_to_json(data.top_commenters),
            "top_liked_authors": ranked_to_json(data.top_liked_authors),
        },
        "highlights": {
            "first_post": first_post_val,
            "longest_post": longest_post_val,
        },
    });
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 4. 年度表情包与多媒体报告 (alpha-media-v1)                                   */
/* -------------------------------------------------------------------------- */

#[allow(clippy::too_many_arguments)]
pub(crate) fn serialize_media_report(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap: &Path,
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);

    let mut convs_analyzed = 0u64;
    let mut convs_failed = 0u64;
    let mut images_sent = 0u64;
    let mut images_recv = 0u64;
    let mut videos_sent = 0u64;
    let mut videos_recv = 0u64;
    let mut voices_sent = 0u64;
    let mut voices_recv = 0u64;
    let mut voice_sent_ms = 0u64;
    let mut voice_recv_ms = 0u64;
    let mut long_voice_count = 0u64;
    let mut emojis_sent = 0u64;
    let mut emojis_recv = 0u64;
    let mut calls_sent = 0u64;
    let mut calls_recv = 0u64;
    let mut night_calls = 0u64;
    let mut total_bytes = 0u64;

    let mut emoji_md5_counts: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut emoji_hints: HashMap<String, EmojiResolveHint> = HashMap::new();
    let mut emoji_friends: Vec<Value> = Vec::new();
    let mut voice_friends: Vec<Value> = Vec::new();
    let mut call_friends: Vec<Value> = Vec::new();
    let mut visual_friends: Vec<Value> = Vec::new();
    let mut longest_voice: Option<(u64, i32, String, String, String)> = None;
    let mut monthly_map: BTreeMap<String, [u64; 5]> = BTreeMap::new(); // img, voice, video, emoji, call
    let mut month_keys: BTreeSet<String> = BTreeSet::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let mut fe_s = 0u64;
        let mut fe_r = 0u64;
        let mut fv_cnt = 0u64;
        let mut fv_ms = 0u64;
        let mut fc_cnt = 0u64;
        let mut fi_img = 0u64;
        let mut fi_vid = 0u64;

        for m in msgs {
            if m.is_system {
                continue;
            }
            let slot_idx = match m.aggregate_category {
                "image" => Some(0usize),
                "voice" => Some(1),
                "video" => Some(2),
                "emoji" => Some(3),
                "call" => Some(4),
                _ => None,
            };
            let Some(si) = slot_idx else { continue };
            if let Some(sz) = m.media_size_bytes {
                total_bytes = total_bytes.saturating_add(sz);
            }
            let is_mine = m.direction == 2;
            if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                let ym = dt.format("%Y-%m").to_string();
                month_keys.insert(ym.clone());
                monthly_map.entry(ym).or_insert([0; 5])[si] += 1;
            }
            match si {
                0 => {
                    fi_img += 1;
                    if is_mine { images_sent += 1; } else { images_recv += 1; }
                }
                1 => {
                    fv_cnt += 1;
                    let dur = m.voice_duration_ms.unwrap_or(0);
                    fv_ms = fv_ms.saturating_add(dur);
                    if dur >= 50_000 {
                        long_voice_count += 1;
                    }
                    if is_mine {
                        voices_sent += 1;
                        voice_sent_ms = voice_sent_ms.saturating_add(dur);
                    } else {
                        voices_recv += 1;
                        voice_recv_ms = voice_recv_ms.saturating_add(dur);
                    }
                    if dur > longest_voice.as_ref().map(|x| x.0).unwrap_or(0) {
                        if let Some(ds) = date_string(off, m.sent_at_unix_ms) {
                            longest_voice = Some((dur, m.direction, ds, clamp_id(&conv.id), conv.display_name.clone()));
                        }
                    }
                }
                2 => {
                    fi_vid += 1;
                    if is_mine { videos_sent += 1; } else { videos_recv += 1; }
                }
                3 => {
                    if is_mine {
                        emojis_sent += 1;
                        fe_s += 1;
                    } else {
                        emojis_recv += 1;
                        fe_r += 1;
                    }
                    if let Some(md5) = m.media_md5s.first() {
                        let key = md5.to_ascii_lowercase();
                        let e = emoji_md5_counts.entry(key.clone()).or_insert((0, 0, 0));
                        e.0 += 1;
                        if is_mine { e.1 += 1; } else { e.2 += 1; }
                        let hint = emoji_hints.entry(key).or_default();
                        for alt in m.media_md5s.iter().skip(1) {
                            hint.push_alt_md5(alt);
                        }
                        hint.push_conv_md5(md5_hex(&conv.id));
                        if hint.needs_xml_meta() {
                            hint.merge_xml_meta(&extract_emoji_xml_meta(&m.raw_content));
                        }
                    }
                }
                4 => {
                    fc_cnt += 1;
                    if is_mine { calls_sent += 1; } else { calls_recv += 1; }
                    if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                        if is_night_hour(dt.hour()) {
                            night_calls += 1;
                        }
                    }
                }
                _ => {}
            }
        }
        if fe_s + fe_r > 0 {
            emoji_friends.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "total": fe_s + fe_r,
                "sent": fe_s,
                "received": fe_r,
            }));
        }
        if fv_cnt > 0 {
            voice_friends.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "count": fv_cnt,
                "duration_ms": fv_ms,
            }));
        }
        if fc_cnt > 0 {
            call_friends.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "count": fc_cnt,
            }));
        }
        if fi_img + fi_vid > 0 {
            visual_friends.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "images": fi_img,
                "videos": fi_vid,
            }));
        }
    }

    let distinct_emojis = emoji_md5_counts.len() as u64;
    let mut top_emo_vec: Vec<(String, u64, u64, u64)> = emoji_md5_counts
        .into_iter()
        .map(|(k, (t, s, r))| (k, t, s, r))
        .collect();
    top_emo_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_emo_vec.truncate(10);

    let mut emo_resolver = if top_emo_vec.is_empty() {
        None
    } else {
        Some(EmoticonPreviewResolver::new(acc, layout, Some(snap)))
    };
    let top_emojis_json: Vec<Value> = top_emo_vec
        .into_iter()
        .map(|(md5, count, sent, received)| {
            let preview = emo_resolver
                .as_mut()
                .and_then(|r| r.load_preview_data_uri_with_hint(&md5, emoji_hints.get(&md5)));
            json!({
                "md5": clamp_chars(&md5, 64),
                "count": count,
                "sent": sent,
                "received": received,
                "preview_data_uri": preview,
            })
        })
        .collect();

    emoji_friends.sort_by(|a, b| b["total"].as_u64().unwrap_or(0).cmp(&a["total"].as_u64().unwrap_or(0)));
    emoji_friends.truncate(8);
    voice_friends.sort_by(|a, b| b["duration_ms"].as_u64().unwrap_or(0).cmp(&a["duration_ms"].as_u64().unwrap_or(0)).then_with(|| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0))));
    voice_friends.truncate(8);
    call_friends.sort_by(|a, b| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)));
    call_friends.truncate(8);
    visual_friends.sort_by(|a, b| {
        let ta = a["images"].as_u64().unwrap_or(0) + a["videos"].as_u64().unwrap_or(0);
        let tb = b["images"].as_u64().unwrap_or(0) + b["videos"].as_u64().unwrap_or(0);
        tb.cmp(&ta)
    });
    visual_friends.truncate(8);

    let total_images = images_sent + images_recv;
    let total_voices = voices_sent + voices_recv;
    let total_videos = videos_sent + videos_recv;
    let total_emojis = emojis_sent + emojis_recv;
    let total_calls = calls_sent + calls_recv;
    let total_media = total_images + total_voices + total_videos + total_emojis + total_calls;

    let monthly: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| {
            let arr = monthly_map.get(&m).copied().unwrap_or([0; 5]);
            json!({
                "month": m,
                "images": arr[0],
                "voices": arr[1],
                "videos": arr[2],
                "emojis": arr[3],
                "calls": arr[4],
            })
        })
        .collect();

    let mut report = json!({
        "algorithm_version": "alpha-media-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "overview": {
            "conversations_analyzed": convs_analyzed,
            "conversations_failed": convs_failed,
            "conversations_excluded": excluded_count as u64,
            "truncated": convs_failed > 0,
            "total_media": total_media,
            "images": total_images,
            "voices": total_voices,
            "videos": total_videos,
            "emojis": total_emojis,
            "calls": total_calls,
            "total_bytes": total_bytes,
        },
        "emojis": {
            "total": total_emojis,
            "sent": emojis_sent,
            "received": emojis_recv,
            "distinct_count": distinct_emojis,
            "top_emojis": top_emojis_json,
            "top_friends": emoji_friends,
        },
        "voices": {
            "total": total_voices,
            "sent": voices_sent,
            "received": voices_recv,
            "total_duration_ms": voice_sent_ms + voice_recv_ms,
            "sent_duration_ms": voice_sent_ms,
            "received_duration_ms": voice_recv_ms,
            "long_voice_count": long_voice_count,
            "longest_voice": longest_voice.map(|(dur, dir, date, cid, name)| json!({
                "conversation_id": cid,
                "display_name": name,
                "duration_ms": dur,
                "direction": dir,
                "date": date,
            })),
            "top_friends": voice_friends,
        },
        "calls": {
            "total": total_calls,
            "sent": calls_sent,
            "received": calls_recv,
            "night_calls": night_calls,
            "top_friends": call_friends,
        },
        "visuals": {
            "images_sent": images_sent,
            "images_received": images_recv,
            "videos_sent": videos_sent,
            "videos_received": videos_recv,
            "top_friends": visual_friends,
        },
        "monthly": monthly,
    });
    if let Some(r) = failure_reasons(convs_failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 5. 年度人情账单·红包与转账报告 (alpha-ledger-v1)                             */
/* -------------------------------------------------------------------------- */

pub(crate) fn serialize_ledger_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);

    let special_defs: &[(u64, &str)] = &[
        (52000, "520 表白款"),
        (131400, "1314 一生一世"),
        (66600, "666 顺顺利利"),
        (88800, "888 发发发"),
        (20000, "200 满额红包"),
        (6666, "66.66 六六大顺"),
        (8888, "88.88 财源滚滚"),
        (5200, "52.00 小甜蜜"),
    ];

    let mut convs_analyzed = 0u64;
    let mut convs_failed = 0u64;
    let mut transfer_sent_count = 0u64;
    let mut transfer_recv_count = 0u64;
    let mut transfer_sent_cents = 0u64;
    let mut transfer_recv_cents = 0u64;
    let mut red_packet_sent_count = 0u64;
    let mut red_packet_recv_count = 0u64;
    let mut red_packet_group_count = 0u64;

    let mut seen_transfers: HashSet<String> = HashSet::new();
    let mut max_transfer: Option<(u64, i32, String, String, String)> = None;
    let mut special_counts: HashMap<u64, u64> = HashMap::new();
    let mut blessings: HashMap<String, u64> = HashMap::new();
    let mut partners: Vec<Value> = Vec::new();
    let mut rp_groups: Vec<Value> = Vec::new();
    let mut monthly_map: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    let mut month_keys: BTreeSet<String> = BTreeSet::new();
    let mut day_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let is_group = is_group_id(&conv.id);
        let mut p_ts_cents = 0u64;
        let mut p_tr_cents = 0u64;
        let mut p_t_cnt = 0u64;
        let mut p_rp_s = 0u64;
        let mut p_rp_r = 0u64;
        let mut g_rp = 0u64;
        let mut g_rp_s = 0u64;

        for m in msgs {
            if m.is_system {
                continue;
            }
            let is_mine = m.direction == 2;
            match m.aggregate_category {
                "transfer" => {
                    let paysubtype = extract_xml_text(&m.raw_content, "paysubtype")
                        .and_then(|s| s.trim().parse::<u32>().ok());
                    // Ignore confirmation / receipt echoes (paysubtype == 3)
                    if paysubtype == Some(3) {
                        continue;
                    }
                    let tid = extract_xml_text(&m.raw_content, "transferid")
                        .or_else(|| extract_xml_text(&m.raw_content, "transcationid"))
                        .unwrap_or_default()
                        .trim()
                        .to_string();
                    if !tid.is_empty() && !seen_transfers.insert(tid) {
                        continue;
                    }
                    let cents = extract_xml_text(&m.raw_content, "feedesc")
                        .and_then(|s| parse_cny_cents(&s))
                        .unwrap_or(0);
                    if is_mine {
                        transfer_sent_count += 1;
                        transfer_sent_cents = transfer_sent_cents.saturating_add(cents);
                        p_ts_cents = p_ts_cents.saturating_add(cents);
                    } else {
                        transfer_recv_count += 1;
                        transfer_recv_cents = transfer_recv_cents.saturating_add(cents);
                        p_tr_cents = p_tr_cents.saturating_add(cents);
                    }
                    p_t_cnt += 1;
                    if cents > 0 {
                        if special_defs.iter().any(|(v, _)| *v == cents) {
                            *special_counts.entry(cents).or_insert(0) += 1;
                        }
                        if cents > max_transfer.as_ref().map(|x| x.0).unwrap_or(0) {
                            if let Some(ds) = date_string(off, m.sent_at_unix_ms) {
                                max_transfer = Some((cents, m.direction, ds, clamp_id(&conv.id), conv.display_name.clone()));
                            }
                        }
                    }
                    if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                        let ym = dt.format("%Y-%m").to_string();
                        month_keys.insert(ym.clone());
                        let me = monthly_map.entry(ym).or_insert((0, 0, 0));
                        if is_mine { me.0 = me.0.saturating_add(cents); } else { me.1 = me.1.saturating_add(cents); }
                        let ds = dt.date_naive().format("%Y-%m-%d").to_string();
                        let de = day_map.entry(ds).or_insert((0, 0));
                        de.0 += 1;
                        de.1 = de.1.saturating_add(cents);
                    }
                }
                "red_packet" => {
                    if is_group {
                        red_packet_group_count += 1;
                        g_rp += 1;
                        if is_mine { g_rp_s += 1; }
                    } else if is_mine {
                        red_packet_sent_count += 1;
                        p_rp_s += 1;
                    } else {
                        red_packet_recv_count += 1;
                        p_rp_r += 1;
                    }
                    if let Some(title) = extract_xml_text(&m.raw_content, "sendertitle") {
                        let t = title.trim();
                        if !t.is_empty() && t.chars().count() <= 60 {
                            *blessings.entry(clamp_chars(t, 120)).or_insert(0) += 1;
                        }
                    }
                    if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                        let ym = dt.format("%Y-%m").to_string();
                        month_keys.insert(ym.clone());
                        monthly_map.entry(ym).or_insert((0, 0, 0)).2 += 1;
                        let ds = dt.date_naive().format("%Y-%m-%d").to_string();
                        day_map.entry(ds).or_insert((0, 0)).0 += 1;
                    }
                }
                _ => {}
            }
        }

        if !is_group && (p_t_cnt + p_rp_s + p_rp_r > 0) {
            partners.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "transfer_sent_cents": p_ts_cents,
                "transfer_received_cents": p_tr_cents,
                "transfer_count": p_t_cnt,
                "red_packet_sent": p_rp_s,
                "red_packet_received": p_rp_r,
            }));
        } else if is_group && g_rp > 0 {
            rp_groups.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "count": g_rp,
                "sent": g_rp_s,
            }));
        }
    }

    partners.sort_by(|a, b| {
        let va = a["transfer_sent_cents"].as_u64().unwrap_or(0) + a["transfer_received_cents"].as_u64().unwrap_or(0);
        let vb = b["transfer_sent_cents"].as_u64().unwrap_or(0) + b["transfer_received_cents"].as_u64().unwrap_or(0);
        vb.cmp(&va).then_with(|| {
            let ca = a["transfer_count"].as_u64().unwrap_or(0) + a["red_packet_sent"].as_u64().unwrap_or(0) + a["red_packet_received"].as_u64().unwrap_or(0);
            let cb = b["transfer_count"].as_u64().unwrap_or(0) + b["red_packet_sent"].as_u64().unwrap_or(0) + b["red_packet_received"].as_u64().unwrap_or(0);
            cb.cmp(&ca)
        })
    });
    partners.truncate(10);

    rp_groups.sort_by(|a, b| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)));
    rp_groups.truncate(8);

    let mut special_json: Vec<Value> = special_defs
        .iter()
        .filter_map(|&(cents, label)| {
            let c = special_counts.get(&cents).copied().unwrap_or(0);
            if c > 0 {
                Some(json!({ "label": label, "amount_cents": cents, "count": c }))
            } else {
                None
            }
        })
        .collect();
    special_json.sort_by(|a, b| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)));

    let mut blessing_rows: Vec<(String, u64)> = blessings.into_iter().collect();
    blessing_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    blessing_rows.truncate(12);

    let mut peak_days: Vec<(String, u64, u64)> = day_map.into_iter().map(|(d, (c, v))| (d, c, v)).collect();
    peak_days.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    peak_days.truncate(5);
    let peak_days_json: Vec<Value> = peak_days
        .into_iter()
        .map(|(date, total_count, transfer_cents)| {
            json!({ "date": date, "total_count": total_count, "transfer_cents": transfer_cents })
        })
        .collect();

    let monthly: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| {
            let (s, r, rp) = monthly_map.get(&m).copied().unwrap_or((0, 0, 0));
            json!({
                "month": m,
                "transfer_sent_cents": s,
                "transfer_received_cents": r,
                "red_packet_count": rp,
            })
        })
        .collect();

    let mut report = json!({
        "algorithm_version": "alpha-ledger-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "overview": {
            "conversations_analyzed": convs_analyzed,
            "conversations_failed": convs_failed,
            "conversations_excluded": excluded_count as u64,
            "truncated": convs_failed > 0,
            "transfer_sent_count": transfer_sent_count,
            "transfer_received_count": transfer_recv_count,
            "transfer_sent_cents": transfer_sent_cents,
            "transfer_received_cents": transfer_recv_cents,
            "red_packet_sent_count": red_packet_sent_count,
            "red_packet_received_count": red_packet_recv_count,
            "red_packet_group_count": red_packet_group_count,
        },
        "highlights": {
            "max_transfer": max_transfer.map(|(cents, dir, date, cid, name)| json!({
                "conversation_id": cid,
                "display_name": name,
                "amount_cents": cents,
                "direction": dir,
                "date": date,
            })),
            "special_amounts": special_json,
        },
        "top_partners": partners,
        "top_red_packet_groups": rp_groups,
        "top_blessings": phrases_json(blessing_rows),
        "monthly": monthly,
        "peak_days": peak_days_json,
    });
    if let Some(r) = failure_reasons(convs_failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 6. 年度工作与生活边界报告 (alpha-worklife-v1)                                */
/* -------------------------------------------------------------------------- */

#[allow(clippy::too_many_arguments)]
pub(crate) fn serialize_worklife_report(
    acc: &StoredAccount,
    layout: &AccountDbLayout,
    snap: &Path,
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);

    let enterprise_set: HashSet<String> = read_contacts_all(
        layout,
        acc.database_key_hex.as_deref(),
        &acc.per_db_keys,
        Some(snap),
    )
    .unwrap_or_default()
    .into_iter()
    .filter(|c| c.category.starts_with("enterprise"))
    .map(|c| c.username)
    .collect();

    let mut convs_analyzed = 0u64;
    let mut convs_failed = 0u64;
    let mut total_messages = 0u64;
    let mut work_hours_messages = 0u64;
    let mut after_hours_messages = 0u64;
    let mut weekend_messages = 0u64;
    let mut late_night_messages = 0u64;
    let mut enterprise_friends = 0u64;
    let mut enterprise_groups = 0u64;
    let mut enterprise_messages = 0u64;
    let mut group_mentions_total = 0u64;
    let mut group_mentions_after_hours = 0u64;

    let mut grid = [[0u64; 24]; 7];
    let mut month_keys: BTreeSet<String> = BTreeSet::new();

    #[derive(Default)]
    struct MonthBattery {
        messages: u64,
        work_msgs: u64,
        inbound_sessions: u64,
        replied_sessions: u64,
        reply_acc: ReplyAcc,
    }
    let mut monthly_battery: BTreeMap<String, MonthBattery> = BTreeMap::new();

    let mut inbound_sessions = 0u64;
    let mut replied_sessions = 0u64;
    let mut fast_replies = 0u64;
    let mut global_reply = ReplyAcc::default();

    let mut total_files = 0u64;
    let mut sent_files = 0u64;
    let mut received_files = 0u64;
    let mut total_file_bytes = 0u64;
    let mut ext_stats: HashMap<String, (u64, u64)> = HashMap::new();
    let mut file_partners: Vec<Value> = Vec::new();
    let mut chat_rows: Vec<(Value, u64, bool, f64, u64)> = Vec::new(); // json, total, is_ent, work_share, after+weekend

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let is_group = is_group_id(&conv.id);
        let is_ent = is_enterprise_id(&conv.id, &enterprise_set);
        let mut c_total = 0u64;
        let mut c_work = 0u64;
        let mut c_after = 0u64;
        let mut c_weekend = 0u64;
        let mut c_files = 0u64;
        let mut c_file_bytes = 0u64;

        let valid_msgs: Vec<&ParsedMessage> = msgs
            .iter()
            .filter(|m| !m.is_system && m.sent_at_unix_ms > 0)
            .collect();

        if is_group {
            let found = collect_group_mentions(&conv.id, msgs, &acc.subject_id, &acc.display_name);
            for item in found {
                group_mentions_total += 1;
                if let Some(dt) = valid_report_dt(off, item.sent_at_unix_ms) {
                    let wd = dt.weekday().num_days_from_monday() as usize;
                    if !is_work_hour(wd, dt.hour()) {
                        group_mentions_after_hours += 1;
                    }
                }
            }
        }

        for &m in &valid_msgs {
            c_total += 1;
            total_messages += 1;
            if is_ent {
                enterprise_messages += 1;
            }
            if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                let h = dt.hour();
                let wd = dt.weekday().num_days_from_monday() as usize;
                grid[wd][h as usize] += 1;
                let ym = dt.format("%Y-%m").to_string();
                month_keys.insert(ym.clone());
                let mb = monthly_battery.entry(ym).or_default();
                mb.messages += 1;
                if is_night_hour(h) {
                    late_night_messages += 1;
                }
                if is_weekend(wd) {
                    weekend_messages += 1;
                    c_weekend += 1;
                } else if is_work_hour(wd, h) {
                    work_hours_messages += 1;
                    c_work += 1;
                    mb.work_msgs += 1;
                } else {
                    after_hours_messages += 1;
                    c_after += 1;
                }
            }
            if m.aggregate_category == "file" {
                total_files += 1;
                c_files += 1;
                let sz = m.media_size_bytes.unwrap_or(0);
                total_file_bytes = total_file_bytes.saturating_add(sz);
                c_file_bytes = c_file_bytes.saturating_add(sz);
                if m.direction == 2 { sent_files += 1; } else { received_files += 1; }
                let ext = m
                    .file_name
                    .as_deref()
                    .map(extract_file_extension)
                    .unwrap_or_else(|| "other".to_string());
                let ee = ext_stats.entry(ext).or_insert((0, 0));
                ee.0 += 1;
                ee.1 = ee.1.saturating_add(sz);
            }
        }

        if c_total > 0 && is_ent {
            if is_group { enterprise_groups += 1; } else { enterprise_friends += 1; }
        }
        if c_files > 0 {
            file_partners.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "count": c_files,
                "bytes": c_file_bytes,
            }));
        }
        if c_total > 0 {
            let work_share = safe_ratio(c_work, c_total);
            let off_sum = c_after + c_weekend;
            let row = json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "is_group": is_group,
                "is_enterprise": is_ent,
                "total_messages": c_total,
                "work_hours_share": work_share,
                "after_hours_messages": off_sum,
            });
            chat_rows.push((row, c_total, is_ent, work_share, off_sum));
        }

        // Social battery on private chats (5-min session model)
        if !is_group && !valid_msgs.is_empty() {
            let mut s_start = 0usize;
            while s_start < valid_msgs.len() {
                let mut s_end = s_start;
                while s_end + 1 < valid_msgs.len()
                    && valid_msgs[s_end + 1].sent_at_unix_ms - valid_msgs[s_end].sent_at_unix_ms
                        <= SESSION_GAP_MS
                {
                    s_end += 1;
                }
                let slice = &valid_msgs[s_start..=s_end];
                if slice[0].direction == 1 {
                    let first_in = slice[0].sent_at_unix_ms;
                    let ym = valid_report_dt(off, first_in).map(|d| d.format("%Y-%m").to_string());
                    inbound_sessions += 1;
                    if let Some(ref k) = ym {
                        monthly_battery.entry(k.clone()).or_default().inbound_sessions += 1;
                    }
                    if let Some(reply) = slice.iter().find(|m| m.direction == 2) {
                        let delta = reply.sent_at_unix_ms - first_in;
                        replied_sessions += 1;
                        global_reply.record(delta);
                        if delta <= FAST_REPLY_MS {
                            fast_replies += 1;
                        }
                        if let Some(ref k) = ym {
                            let mb = monthly_battery.entry(k.clone()).or_default();
                            mb.replied_sessions += 1;
                            mb.reply_acc.record(delta);
                        }
                    }
                }
                s_start = s_end + 1;
            }
        }
    }

    let mut work_chats: Vec<(Value, u64)> = chat_rows
        .iter()
        .filter(|(_, total, is_ent, ws, _)| *is_ent || (*total >= 30 && *ws >= 0.7))
        .map(|(v, total, _, _, _)| (v.clone(), *total))
        .collect();
    work_chats.sort_by(|a, b| b.1.cmp(&a.1));
    let work_chats_json: Vec<Value> = work_chats.into_iter().take(10).map(|(v, _)| v).collect();

    let mut disturbers: Vec<(Value, u64)> = chat_rows
        .into_iter()
        .filter(|(_, total, is_ent, ws, off_sum)| *off_sum > 0 && (*is_ent || (*total >= 30 && *ws >= 0.6)))
        .map(|(v, _, _, _, off_sum)| (v, off_sum))
        .collect();
    disturbers.sort_by(|a, b| b.1.cmp(&a.1));
    let disturbers_json: Vec<Value> = disturbers.into_iter().take(10).map(|(v, _)| v).collect();

    let mut ext_rows: Vec<(String, u64, u64)> = ext_stats
        .into_iter()
        .map(|(e, (c, b))| (e, c, b))
        .collect();
    ext_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    ext_rows.truncate(8);
    let ext_json: Vec<Value> = ext_rows
        .into_iter()
        .map(|(ext, count, bytes)| json!({ "ext": ext, "count": count, "bytes": bytes }))
        .collect();

    file_partners.sort_by(|a, b| {
        b["bytes"].as_u64().unwrap_or(0).cmp(&a["bytes"].as_u64().unwrap_or(0))
            .then_with(|| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)))
    });
    file_partners.truncate(8);

    let mut lowest_battery: Option<(String, Option<f64>, Option<u64>)> = None;
    let mut peak_battery: Option<(String, Option<f64>, Option<u64>)> = None;
    let monthly_json: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| {
            let mb = monthly_battery.get(&m);
            let messages = mb.map(|x| x.messages).unwrap_or(0);
            let work_share = mb.map(|x| safe_ratio(x.work_msgs, x.messages)).unwrap_or(0.0);
            let reply_rate = mb.and_then(|x| {
                if x.inbound_sessions > 0 { Some(safe_ratio(x.replied_sessions, x.inbound_sessions)) } else { None }
            });
            let avg_reply_ms = mb.and_then(|x| if x.reply_acc.count > 0 { Some(x.reply_acc.avg_u64()) } else { None });
            if let Some(rr) = reply_rate {
                if mb.map(|x| x.inbound_sessions).unwrap_or(0) >= 5 {
                    if lowest_battery.as_ref().map_or(true, |l| rr < l.1.unwrap_or(2.0)) {
                        lowest_battery = Some((m.clone(), Some(rr), avg_reply_ms));
                    }
                    if peak_battery.as_ref().map_or(true, |p| rr > p.1.unwrap_or(-1.0)) {
                        peak_battery = Some((m.clone(), Some(rr), avg_reply_ms));
                    }
                }
            }
            json!({
                "month": m,
                "messages": messages,
                "reply_rate": reply_rate,
                "avg_reply_ms": avg_reply_ms,
                "work_hours_share": work_share,
            })
        })
        .collect();

    let unreplied_sessions = inbound_sessions.saturating_sub(replied_sessions);
    let reply_rate = if inbound_sessions > 0 { Some(safe_ratio(replied_sessions, inbound_sessions)) } else { None };
    let fast_reply_rate = if inbound_sessions > 0 { Some(safe_ratio(fast_replies, inbound_sessions)) } else { None };
    let avg_reply_ms = if global_reply.count > 0 { Some(global_reply.avg_u64()) } else { None };

    let mut report = json!({
        "algorithm_version": "alpha-worklife-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "overview": {
            "conversations_analyzed": convs_analyzed,
            "conversations_failed": convs_failed,
            "conversations_excluded": excluded_count as u64,
            "truncated": convs_failed > 0,
            "total_messages": total_messages,
            "work_hours_messages": work_hours_messages,
            "after_hours_messages": after_hours_messages,
            "weekend_messages": weekend_messages,
            "late_night_messages": late_night_messages,
            "enterprise_friends": enterprise_friends,
            "enterprise_groups": enterprise_groups,
            "enterprise_messages": enterprise_messages,
            "group_mentions_total": group_mentions_total,
            "group_mentions_after_hours": group_mentions_after_hours,
        },
        "work_chats": work_chats_json,
        "after_hours_disturbers": disturbers_json,
        "files": {
            "total_files": total_files,
            "sent_files": sent_files,
            "received_files": received_files,
            "total_bytes": total_file_bytes,
            "by_extension": ext_json,
            "top_partners": file_partners,
        },
        "social_battery": {
            "inbound_sessions": inbound_sessions,
            "replied_sessions": replied_sessions,
            "unreplied_sessions": unreplied_sessions,
            "reply_rate": reply_rate,
            "fast_reply_rate": fast_reply_rate,
            "avg_reply_ms": avg_reply_ms,
            "monthly": monthly_json,
            "lowest_battery_month": lowest_battery.map(|(month, reply_rate, avg_reply_ms)| json!({ "month": month, "reply_rate": reply_rate, "avg_reply_ms": avg_reply_ms })),
            "peak_battery_month": peak_battery.map(|(month, reply_rate, avg_reply_ms)| json!({ "month": month, "reply_rate": reply_rate, "avg_reply_ms": avg_reply_ms })),
        },
        "heatmap": heatmap_json(&grid),
    });
    if let Some(r) = failure_reasons(convs_failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 7. 跨年编年史 (alpha-chronicle-v1)                                          */
/* -------------------------------------------------------------------------- */

pub(crate) fn serialize_chronicle_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    excluded_count: usize,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);

    #[derive(Default)]
    struct YearAcc {
        total: u64,
        sent: u64,
        received: u64,
        night: u64,
        days: BTreeSet<NaiveDate>,
        hours: [u64; 24],
        months: BTreeMap<String, u64>,
        friends: HashMap<String, (String, u64)>,
        reply_acc: ReplyAcc,
    }

    let mut convs_analyzed = 0u64;
    let mut convs_failed = 0u64;
    let mut total_messages = 0u64;
    let mut all_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut all_friends: HashSet<String> = HashSet::new();
    let mut years_map: BTreeMap<i32, YearAcc> = BTreeMap::new();
    let mut friend_years: HashMap<String, (String, BTreeSet<i32>, BTreeMap<i32, u64>, u64)> = HashMap::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let mut prev_dir: Option<i32> = None;
        let mut prev_ts: Option<i64> = None;
        let mut any_msg = false;

        for m in msgs {
            if m.is_system || m.sent_at_unix_ms <= 0 {
                continue;
            }
            let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) else {
                continue;
            };
            let y = dt.year();
            if !(2011..=2100).contains(&y) {
                continue;
            }
            any_msg = true;
            total_messages += 1;
            let d = dt.date_naive();
            all_dates.insert(d);

            let ya = years_map.entry(y).or_default();
            ya.total += 1;
            if m.direction == 2 { ya.sent += 1; } else if m.direction == 1 { ya.received += 1; }
            let h = dt.hour();
            ya.hours[h as usize] += 1;
            if is_night_hour(h) { ya.night += 1; }
            ya.days.insert(d);
            *ya.months.entry(dt.format("%Y-%m").to_string()).or_insert(0) += 1;
            ya.friends
                .entry(conv.id.clone())
                .or_insert_with(|| (conv.display_name.clone(), 0))
                .1 += 1;

            if let (Some(pt), Some(pd)) = (prev_ts, prev_dir) {
                if pd == 1 && m.direction == 2 {
                    ya.reply_acc.record(m.sent_at_unix_ms - pt);
                }
            }
            prev_ts = Some(m.sent_at_unix_ms);
            prev_dir = Some(m.direction);

            let fy = friend_years
                .entry(conv.id.clone())
                .or_insert_with(|| (conv.display_name.clone(), BTreeSet::new(), BTreeMap::new(), 0));
            fy.1.insert(y);
            *fy.2.entry(y).or_insert(0) += 1;
            fy.3 += 1;
        }
        if any_msg {
            all_friends.insert(conv.id.clone());
        }
    }

    let earliest_year = years_map.keys().next().copied();
    let latest_year = years_map.keys().next_back().copied();
    let peak_year = years_map
        .iter()
        .max_by(|a, b| a.1.total.cmp(&b.1.total))
        .map(|(&y, ya)| json!({ "year": y, "messages": ya.total }));

    let peak_hour_of = |hours: &[u64; 24]| -> Option<u64> {
        hours
            .iter()
            .enumerate()
            .filter(|(_, &v)| v > 0)
            .max_by(|a, b| a.1.cmp(b.1))
            .map(|(h, _)| h as u64)
    };

    let years_json: Vec<Value> = years_map
        .iter()
        .map(|(&y, ya)| {
            let top_friend = ya
                .friends
                .iter()
                .max_by(|a, b| a.1 .1.cmp(&b.1 .1))
                .map(|(id, (name, cnt))| {
                    json!({
                        "conversation_id": clamp_id(id),
                        "display_name": name,
                        "messages": cnt,
                        "share": safe_ratio(*cnt, ya.total),
                    })
                });
            let busiest_month = ya
                .months
                .iter()
                .max_by(|a, b| a.1.cmp(b.1))
                .map(|(m, &c)| json!({ "month": m, "messages": c }));
            json!({
                "year": y,
                "total_messages": ya.total,
                "sent": ya.sent,
                "received": ya.received,
                "active_days": ya.days.len() as u64,
                "friends": ya.friends.len() as u64,
                "night_share": safe_ratio(ya.night, ya.total),
                "avg_reply_ms": if ya.reply_acc.count > 0 { Some(ya.reply_acc.avg_u64()) } else { None },
                "peak_hour": peak_hour_of(&ya.hours),
                "top_friend": top_friend,
                "busiest_month": busiest_month,
            })
        })
        .collect();

    let mut evergreen: Vec<(String, String, usize, i32, i32, u64)> = friend_years
        .iter()
        .filter_map(|(id, (name, ys, _, total))| {
            let (Some(&f), Some(&l)) = (ys.first(), ys.last()) else { return None };
            Some((id.clone(), name.clone(), ys.len(), f, l, *total))
        })
        .collect();
    evergreen.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.5.cmp(&a.5)));
    evergreen.truncate(10);
    let evergreen_json: Vec<Value> = evergreen
        .into_iter()
        .map(|(id, name, years_active, first_year, last_year, total_messages)| {
            json!({
                "conversation_id": clamp_id(&id),
                "display_name": name,
                "years_active": years_active as u64,
                "first_year": first_year,
                "last_year": last_year,
                "total_messages": total_messages,
            })
        })
        .collect();

    let rising_json: Vec<Value> = if let Some(ly) = latest_year {
        let py = ly - 1;
        let mut rising: Vec<(String, String, u64, u64)> = friend_years
            .iter()
            .filter_map(|(id, (name, _, by_y, _))| {
                let lc = by_y.get(&ly).copied().unwrap_or(0);
                let pc = by_y.get(&py).copied().unwrap_or(0);
                if lc >= 30 && lc > pc {
                    Some((id.clone(), name.clone(), lc, pc))
                } else {
                    None
                }
            })
            .collect();
        rising.sort_by(|a, b| (b.2 - b.3).cmp(&(a.2 - a.3)));
        rising.truncate(6);
        rising
            .into_iter()
            .map(|(id, name, lc, pc)| {
                json!({
                    "conversation_id": clamp_id(&id),
                    "display_name": name,
                    "latest_year_messages": lc,
                    "previous_year_messages": pc,
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let rhythm_shift = if years_map.len() >= 2 {
        let (ey, ea) = years_map.iter().next().unwrap();
        let (ly, la) = years_map.iter().next_back().unwrap();
        let avg = |a: &YearAcc| {
            let d = a.days.len().max(1) as f64;
            a.total as f64 / d
        };
        Some(json!({
            "earliest_year": ey,
            "latest_year": ly,
            "earliest_night_share": safe_ratio(ea.night, ea.total),
            "latest_night_share": safe_ratio(la.night, la.total),
            "earliest_peak_hour": peak_hour_of(&ea.hours),
            "latest_peak_hour": peak_hour_of(&la.hours),
            "earliest_daily_avg": avg(ea),
            "latest_daily_avg": avg(la),
        }))
    } else {
        None
    };

    let mut report = json!({
        "algorithm_version": "alpha-chronicle-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": Value::Null,
        "to_unix_ms": Value::Null,
        "year": Value::Null,
        "all_time": true,
        "overview": {
            "conversations_analyzed": convs_analyzed,
            "conversations_failed": convs_failed,
            "conversations_excluded": excluded_count as u64,
            "truncated": convs_failed > 0,
            "earliest_year": earliest_year,
            "latest_year": latest_year,
            "active_years": years_map.len() as u64,
            "total_messages": total_messages,
            "total_friends": all_friends.len() as u64,
            "total_active_days": all_dates.len() as u64,
            "peak_year": peak_year,
        },
        "years": years_json,
        "evergreen_friends": evergreen_json,
        "rising_friends": rising_json,
        "rhythm_shift": rhythm_shift,
    });
    if let Some(r) = failure_reasons(convs_failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 8. 年度分享与兴趣足迹报告 (alpha-shares-v1)                                  */
/* -------------------------------------------------------------------------- */

fn pat_slice_is_mine(
    slice: &str,
    fallback_text: &str,
    fallback_direction: i32,
    self_ids: &HashSet<String>,
) -> bool {
    if let Some(u) = extract_xml_text_ci(slice, "fromUser") {
        let trimmed = u.trim();
        if !trimmed.is_empty() {
            return is_self_sns_user(trimmed, self_ids);
        }
    }
    if slice.contains("你拍了拍")
        || slice.contains("我拍了拍")
        || find_ascii_ci(slice, b"you tickled").is_some()
        || fallback_text.contains("你拍了拍")
        || fallback_text.contains("我拍了拍")
        || find_ascii_ci(fallback_text, b"you tickled").is_some()
    {
        true
    } else if slice.contains("拍了拍你")
        || slice.contains("拍了拍我")
        || find_ascii_ci(slice, b"tickled you").is_some()
        || fallback_text.contains("拍了拍你")
        || fallback_text.contains("拍了拍我")
        || find_ascii_ci(fallback_text, b"tickled you").is_some()
    {
        false
    } else {
        fallback_direction == 2
    }
}

pub(crate) fn extract_pat_events(
    raw_content: &str,
    text: &str,
    fallback_direction: i32,
    self_ids: &HashSet<String>,
) -> Vec<bool> {
    let mut events = Vec::new();
    let mut search_from = 0usize;
    while search_from < raw_content.len() {
        let Some(rel) = find_ascii_ci(&raw_content[search_from..], b"<record") else {
            break;
        };
        let start = search_from + rel;
        let after_name = start + b"<record".len();
        if after_name >= raw_content.len() {
            break;
        }
        let next_byte = raw_content.as_bytes()[after_name];
        if !matches!(next_byte, b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/') {
            search_from = after_name;
            continue;
        }
        let Some(gt_rel) = raw_content[after_name..].find('>') else {
            break;
        };
        let inner_start = after_name + gt_rel + 1;
        let Some(end_rel) = find_ascii_ci(&raw_content[inner_start..], b"</record>") else {
            break;
        };
        let rec_slice = &raw_content[inner_start..inner_start + end_rel];
        events.push(pat_slice_is_mine(rec_slice, "", fallback_direction, self_ids));
        search_from = inner_start + end_rel + b"</record>".len();
    }
    if !events.is_empty() {
        return events;
    }
    let mine = pat_slice_is_mine(raw_content, text, fallback_direction, self_ids);
    if let Some(n) = extract_xml_text_ci(raw_content, "recordNum")
        .and_then(|s| s.trim().parse::<usize>().ok())
    {
        if n >= 2 {
            return vec![mine; n.min(100)];
        }
    }
    vec![mine]
}

pub(crate) fn serialize_shares_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    self_ids: &HashSet<String>,
    excluded_count: usize,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);

    let mut convs_analyzed = 0u64;
    let mut convs_failed = 0u64;
    let mut links_sent = 0u64;
    let mut links_recv = 0u64;
    let mut mini_sent = 0u64;
    let mut mini_recv = 0u64;
    let mut loc_sent = 0u64;
    let mut loc_recv = 0u64;
    let mut pat_sent = 0u64;
    let mut pat_recv = 0u64;
    let mut group_pats = 0u64;

    let mut domains: HashMap<String, (String, u64, u64, u64)> = HashMap::new();
    let mut link_friends: Vec<Value> = Vec::new();
    let mut apps: HashMap<String, (u64, u64, u64)> = HashMap::new();
    let mut places: HashMap<String, (u64, String)> = HashMap::new();
    let mut loc_friends: Vec<Value> = Vec::new();
    let mut pat_partners: Vec<Value> = Vec::new();
    let mut monthly_map: BTreeMap<String, [u64; 4]> = BTreeMap::new();
    let mut month_keys: BTreeSet<String> = BTreeSet::new();

    for (conv, res) in per_conv {
        let Ok(msgs) = res else {
            convs_failed += 1;
            continue;
        };
        convs_analyzed += 1;
        let is_group = is_group_id(&conv.id);
        let mut fl_s = 0u64;
        let mut fl_r = 0u64;
        let mut floc = 0u64;
        let mut fpat = 0u64;

        for m in msgs {
            let is_mine = m.direction == 2;
            let bump_month = |idx: usize, map: &mut BTreeMap<String, [u64; 4]>, keys: &mut BTreeSet<String>| {
                if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                    let ym = dt.format("%Y-%m").to_string();
                    keys.insert(ym.clone());
                    map.entry(ym).or_insert([0; 4])[idx] += 1;
                }
            };
            match m.aggregate_category {
                "link" => {
                    if is_mine { links_sent += 1; fl_s += 1; } else { links_recv += 1; fl_r += 1; }
                    bump_month(0, &mut monthly_map, &mut month_keys);
                    if let Some(url) = extract_xml_text(&m.raw_content, "url") {
                        if let Some(domain) = extract_domain(&url) {
                            let platform = classify_platform(&domain).to_string();
                            let e = domains.entry(domain).or_insert_with(|| (platform, 0, 0, 0));
                            e.1 += 1;
                            if is_mine { e.2 += 1; } else { e.3 += 1; }
                        }
                    }
                }
                "mini_program" => {
                    if is_mine { mini_sent += 1; } else { mini_recv += 1; }
                    bump_month(1, &mut monthly_map, &mut month_keys);
                    let app_name = extract_xml_text(&m.raw_content, "sourcedisplayname")
                        .or_else(|| extract_xml_text(&m.raw_content, "title"))
                        .unwrap_or_default();
                    let t = app_name.trim();
                    if !t.is_empty() {
                        let e = apps.entry(clamp_chars(t, 100)).or_insert((0, 0, 0));
                        e.0 += 1;
                        if is_mine { e.1 += 1; } else { e.2 += 1; }
                    }
                }
                "location" => {
                    if is_mine { loc_sent += 1; } else { loc_recv += 1; }
                    floc += 1;
                    bump_month(2, &mut monthly_map, &mut month_keys);
                    let label = extract_xml_attr(&m.raw_content, "location", "poiname")
                        .or_else(|| extract_xml_attr(&m.raw_content, "location", "label"))
                        .or_else(|| extract_xml_attr(&m.raw_content, "location", "city"))
                        .unwrap_or_default();
                    let t = label.trim();
                    if !t.is_empty() {
                        let ds = date_string(off, m.sent_at_unix_ms).unwrap_or_else(|| "2000-01-01".to_string());
                        let e = places.entry(clamp_chars(t, 140)).or_insert_with(|| (0, ds.clone()));
                        e.0 += 1;
                        if ds > e.1 { e.1 = ds; }
                    }
                }
                "pat" => {
                    for pat_is_mine in extract_pat_events(&m.raw_content, &m.text, m.direction, self_ids) {
                        if is_group {
                            group_pats += 1;
                        } else if pat_is_mine {
                            pat_sent += 1;
                        } else {
                            pat_recv += 1;
                        }
                        fpat += 1;
                        bump_month(3, &mut monthly_map, &mut month_keys);
                    }
                }
                _ => {}
            }
        }

        if !is_group && fl_s + fl_r > 0 {
            link_friends.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "count": fl_s + fl_r,
                "sent": fl_s,
                "received": fl_r,
            }));
        }
        if !is_group && floc > 0 {
            loc_friends.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "count": floc,
            }));
        }
        if !is_group && fpat > 0 {
            pat_partners.push(json!({
                "conversation_id": clamp_id(&conv.id),
                "display_name": conv.display_name,
                "count": fpat,
            }));
        }
    }

    let mut dom_rows: Vec<(String, String, u64, u64, u64)> = domains
        .into_iter()
        .map(|(d, (p, c, s, r))| (p, d, c, s, r))
        .collect();
    dom_rows.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.1.cmp(&b.1)));
    dom_rows.truncate(12);
    let top_platforms: Vec<Value> = dom_rows
        .into_iter()
        .map(|(platform, domain, count, sent, received)| {
            json!({ "platform": platform, "domain": domain, "count": count, "sent": sent, "received": received })
        })
        .collect();

    link_friends.sort_by(|a, b| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)));
    link_friends.truncate(8);

    let mut app_rows: Vec<(String, u64, u64, u64)> = apps
        .into_iter()
        .map(|(n, (c, s, r))| (n, c, s, r))
        .collect();
    app_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    app_rows.truncate(10);
    let top_apps: Vec<Value> = app_rows
        .into_iter()
        .map(|(name, count, sent, received)| json!({ "name": name, "count": count, "sent": sent, "received": received }))
        .collect();

    let distinct_places = places.len() as u64;
    let mut place_rows: Vec<(String, u64, String)> = places.into_iter().map(|(l, (c, d))| (l, c, d)).collect();
    place_rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    place_rows.truncate(15);
    let top_places: Vec<Value> = place_rows
        .into_iter()
        .map(|(label, count, last_date)| json!({ "label": label, "count": count, "last_date": last_date }))
        .collect();

    loc_friends.sort_by(|a, b| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)));
    loc_friends.truncate(5);
    pat_partners.sort_by(|a, b| b["count"].as_u64().unwrap_or(0).cmp(&a["count"].as_u64().unwrap_or(0)));
    pat_partners.truncate(8);

    let links_count = links_sent + links_recv;
    let mini_count = mini_sent + mini_recv;
    let locs_count = loc_sent + loc_recv;
    let pats_total = pat_sent + pat_recv + group_pats;
    let monthly: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| {
            let a = monthly_map.get(&m).copied().unwrap_or([0; 4]);
            json!({
                "month": m,
                "links": a[0],
                "mini_programs": a[1],
                "locations": a[2],
                "pats": a[3],
            })
        })
        .collect();

    let mut report = json!({
        "algorithm_version": "alpha-shares-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "overview": {
            "conversations_analyzed": convs_analyzed,
            "conversations_failed": convs_failed,
            "conversations_excluded": excluded_count as u64,
            "truncated": convs_failed > 0,
            "total_shares": links_count + mini_count + locs_count + pats_total,
            "links_count": links_count,
            "mini_programs_count": mini_count,
            "locations_count": locs_count,
            "pats_count": pats_total,
        },
        "links": {
            "sent": links_sent,
            "received": links_recv,
            "top_platforms": top_platforms,
            "top_friends": link_friends,
        },
        "mini_programs": {
            "sent": mini_sent,
            "received": mini_recv,
            "top_apps": top_apps,
        },
        "locations": {
            "sent": loc_sent,
            "received": loc_recv,
            "distinct_places": distinct_places,
            "top_places": top_places,
            "top_friends": loc_friends,
        },
        "pats": {
            "total": pats_total,
            "sent": pat_sent,
            "received": pat_recv,
            "group_pats": group_pats,
            "top_partners": pat_partners,
        },
        "monthly": monthly,
    });
    if let Some(r) = failure_reasons(convs_failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

/* -------------------------------------------------------------------------- */
/* 9. 多人关系对比报告·小圈子 (alpha-circle-v1)                                 */
/* -------------------------------------------------------------------------- */

pub(crate) fn serialize_circle_report(
    per_conv: &[(TargetConv, Result<Vec<ParsedMessage>, String>)],
    first_ever_map: &HashMap<String, i64>,
    from_unix_ms: Option<i64>,
    to_unix_ms: Option<i64>,
    utc_offset: i32,
) -> Result<Vec<u8>, &'static str> {
    if !(2..=5).contains(&per_conv.len()) {
        return Err("ANALYSIS_OPTIONS_INVALID");
    }
    let off = fixed_offset(utc_offset);
    let (year, all_time) = period_fields(from_unix_ms, to_unix_ms, utc_offset);

    struct MemberStats {
        id: String,
        name: String,
        total: u64,
        sent: u64,
        received: u64,
        words_mine: u64,
        words_peer: u64,
        active_days: u64,
        night_messages: u64,
        starts_mine: u64,
        starts_peer: u64,
        my_reply_avg_ms: Option<u64>,
        peer_reply_avg_ms: Option<u64>,
        longest_streak_days: u64,
        first_ever_unix_ms: Option<i64>,
        peak_hour: Option<u64>,
        emoji_count: u64,
        voice_count: u64,
        image_count: u64,
    }

    let mut convs_failed = 0u64;
    let mut total_messages = 0u64;
    let mut sent_messages = 0u64;
    let mut received_messages = 0u64;
    let mut all_dates: BTreeSet<NaiveDate> = BTreeSet::new();
    let mut month_keys: BTreeSet<String> = BTreeSet::new();
    let mut monthly_matrix: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut member_stats: Vec<MemberStats> = Vec::with_capacity(per_conv.len());
    let mut phrase_presence: HashMap<String, (u64, HashSet<usize>)> = HashMap::new();

    for (idx, (conv, res)) in per_conv.iter().enumerate() {
        let msgs = match res {
            Ok(m) => m.as_slice(),
            Err(_) => {
                convs_failed += 1;
                &[][..]
            }
        };

        let mut total = 0u64;
        let mut sent = 0u64;
        let mut recv = 0u64;
        let mut words_mine = 0u64;
        let mut words_peer = 0u64;
        let mut night = 0u64;
        let mut starts_mine = 0u64;
        let mut starts_peer = 0u64;
        let mut emoji = 0u64;
        let mut voice = 0u64;
        let mut image = 0u64;
        let mut days: BTreeSet<NaiveDate> = BTreeSet::new();
        let mut hours = [0u64; 24];
        let mut my_reply = ReplyAcc::default();
        let mut peer_reply = ReplyAcc::default();
        let mut prev_ts: Option<i64> = None;
        let mut prev_dir: Option<i32> = None;
        let mut local_texts: Vec<&str> = Vec::new();

        for m in msgs {
            if m.is_system {
                continue;
            }
            total += 1;
            total_messages += 1;
            if m.direction == 2 {
                sent += 1;
                sent_messages += 1;
                if m.export_kind == "text" {
                    words_mine = words_mine.saturating_add(count_words(&m.text));
                }
            } else if m.direction == 1 {
                recv += 1;
                received_messages += 1;
                if m.export_kind == "text" {
                    words_peer = words_peer.saturating_add(count_words(&m.text));
                }
            }
            match m.aggregate_category {
                "emoji" => emoji += 1,
                "voice" => voice += 1,
                "image" => image += 1,
                _ => {}
            }
            if is_effective_phrase(m) {
                local_texts.push(m.text.trim());
            }

            if m.sent_at_unix_ms > 0 {
                if prev_ts.map_or(true, |p| m.sent_at_unix_ms - p > GROUP_BURST_GAP_MS) {
                    if m.direction == 2 { starts_mine += 1; } else if m.direction == 1 { starts_peer += 1; }
                } else if let (Some(pt), Some(pd)) = (prev_ts, prev_dir) {
                    if pd == 1 && m.direction == 2 {
                        my_reply.record(m.sent_at_unix_ms - pt);
                    } else if pd == 2 && m.direction == 1 {
                        peer_reply.record(m.sent_at_unix_ms - pt);
                    }
                }
                prev_ts = Some(m.sent_at_unix_ms);
                prev_dir = Some(m.direction);

                if let Some(dt) = valid_report_dt(off, m.sent_at_unix_ms) {
                    let h = dt.hour();
                    hours[h as usize] += 1;
                    if is_night_hour(h) { night += 1; }
                    let d = dt.date_naive();
                    days.insert(d);
                    all_dates.insert(d);
                    let ym = dt.format("%Y-%m").to_string();
                    month_keys.insert(ym.clone());
                    monthly_matrix
                        .entry(ym)
                        .or_insert_with(|| vec![0u64; per_conv.len()])[idx] += 1;
                }
            }
        }

        for (text, cnt) in extract_phrases(&local_texts, 40) {
            let pe = phrase_presence
                .entry(text)
                .or_insert_with(|| (0, HashSet::new()));
            pe.0 += cnt;
            pe.1.insert(idx);
        }

        let peak_hour = hours
            .iter()
            .enumerate()
            .filter(|(_, &v)| v > 0)
            .max_by(|a, b| a.1.cmp(b.1))
            .map(|(h, _)| h as u64);
        let streak = longest_consecutive_streak(&days).map(|(d, _, _)| d as u64).unwrap_or(0);
        member_stats.push(MemberStats {
            id: clamp_id(&conv.id),
            name: conv.display_name.clone(),
            total,
            sent,
            received: recv,
            words_mine,
            words_peer,
            active_days: days.len() as u64,
            night_messages: night,
            starts_mine,
            starts_peer,
            my_reply_avg_ms: if my_reply.count > 0 { Some(my_reply.avg_u64()) } else { None },
            peer_reply_avg_ms: if peer_reply.count > 0 { Some(peer_reply.avg_u64()) } else { None },
            longest_streak_days: streak,
            first_ever_unix_ms: first_ever_map.get(&conv.id).copied(),
            peak_hour,
            emoji_count: emoji,
            voice_count: voice,
            image_count: image,
        });
    }

    let award = |m: &MemberStats, val: f64| json!({
        "conversation_id": m.id,
        "display_name": m.name,
        "value_number": val,
    });

    let most_messages = member_stats.iter().filter(|m| m.total > 0).max_by_key(|m| m.total).map(|m| award(m, m.total as f64));
    let fastest_my_reply = member_stats.iter().filter_map(|m| m.my_reply_avg_ms.map(|v| (m, v))).min_by_key(|x| x.1).map(|(m, v)| award(m, v as f64));
    let fastest_peer_reply = member_stats.iter().filter_map(|m| m.peer_reply_avg_ms.map(|v| (m, v))).min_by_key(|x| x.1).map(|(m, v)| award(m, v as f64));
    let most_night = member_stats.iter().filter(|m| m.night_messages > 0).max_by_key(|m| m.night_messages).map(|m| award(m, m.night_messages as f64));
    let longest_streak = member_stats.iter().filter(|m| m.longest_streak_days > 0).max_by_key(|m| m.longest_streak_days).map(|m| award(m, m.longest_streak_days as f64));
    let most_balanced = member_stats
        .iter()
        .filter(|m| m.sent > 0 && m.received > 0)
        .map(|m| {
            let bal = m.sent.min(m.received) as f64 / m.sent.max(m.received) as f64;
            (m, bal)
        })
        .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
        .map(|(m, bal)| award(m, bal));
    let earliest_known = member_stats
        .iter()
        .filter_map(|m| m.first_ever_unix_ms.map(|v| (m, v)))
        .min_by_key(|x| x.1)
        .map(|(m, v)| award(m, v as f64));

    let members_json: Vec<Value> = member_stats
        .iter()
        .map(|m| {
            let starts_total = m.starts_mine + m.starts_peer;
            let rate_mine = if starts_total > 0 { Some(safe_ratio(m.starts_mine, starts_total)) } else { None };
            json!({
                "conversation_id": m.id,
                "display_name": m.name,
                "total_messages": m.total,
                "sent": m.sent,
                "received": m.received,
                "words_mine": m.words_mine,
                "words_peer": m.words_peer,
                "active_days": m.active_days,
                "night_messages": m.night_messages,
                "night_share": safe_ratio(m.night_messages, m.total),
                "starts_mine": m.starts_mine,
                "starts_peer": m.starts_peer,
                "rate_mine": rate_mine,
                "my_reply_avg_ms": m.my_reply_avg_ms,
                "peer_reply_avg_ms": m.peer_reply_avg_ms,
                "longest_streak_days": m.longest_streak_days,
                "first_ever_unix_ms": m.first_ever_unix_ms,
                "peak_hour": m.peak_hour,
                "emoji_count": m.emoji_count,
                "voice_count": m.voice_count,
                "image_count": m.image_count,
            })
        })
        .collect();

    let monthly_json: Vec<Value> = fill_months(year, &month_keys)
        .into_iter()
        .map(|m| {
            let counts = monthly_matrix
                .get(&m)
                .cloned()
                .unwrap_or_else(|| vec![0u64; per_conv.len()]);
            json!({ "month": m, "counts": counts })
        })
        .collect();

    let mut shared: Vec<(String, u64, usize)> = phrase_presence
        .into_iter()
        .filter_map(|(text, (tot, members))| {
            if members.len() >= 2 {
                Some((text, tot, members.len()))
            } else {
                None
            }
        })
        .collect();
    shared.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.1.cmp(&a.1)));
    shared.truncate(16);
    let shared_json: Vec<Value> = shared
        .into_iter()
        .map(|(text, total, member_count)| {
            json!({ "text": text, "total": total, "member_count": member_count as u64 })
        })
        .collect();

    let mut report = json!({
        "algorithm_version": "alpha-circle-v1",
        "utc_offset_minutes": utc_offset,
        "from_unix_ms": from_unix_ms,
        "to_unix_ms": to_unix_ms,
        "year": year,
        "all_time": all_time,
        "overview": {
            "member_count": per_conv.len() as u64,
            "total_messages": total_messages,
            "sent_messages": sent_messages,
            "received_messages": received_messages,
            "active_days": all_dates.len() as u64,
            "conversations_failed": convs_failed,
            "truncated": convs_failed > 0,
        },
        "members": members_json,
        "awards": {
            "most_messages": most_messages,
            "fastest_my_reply": fastest_my_reply,
            "fastest_peer_reply": fastest_peer_reply,
            "most_night": most_night,
            "longest_streak": longest_streak,
            "most_balanced": most_balanced,
            "earliest_known": earliest_known,
        },
        "monthly": monthly_json,
        "shared_phrases": shared_json,
    });
    if let Some(r) = failure_reasons(convs_failed) {
        report["read_failure_reasons"] = r;
    }
    serde_json::to_vec(&report).map_err(|_| "ANALYSIS_REPORT_INVALID")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn mk_msg(
        local_id: i32,
        ts_ms: i64,
        dir: i32,
        sender: &str,
        cat: &'static str,
        kind: &'static str,
        text: &str,
        raw: &str,
    ) -> ParsedMessage {
        ParsedMessage {
            id: local_id.to_string(),
            conversation_id: String::new(),
            local_id,
            server_id: local_id as i64,
            sent_at_unix_ms: ts_ms,
            sort_seq: ts_ms,
            direction: dir,
            export_kind: kind,
            aggregate_category: cat,
            is_system: false,
            text: text.to_string(),
            raw_content: raw.to_string(),
            raw_source: String::new(),
            sender_id: sender.to_string(),
            source_type: 1,
            voice_transcript: String::new(),
            media_md5s: Vec::new(),
            media_size_bytes: None,
            voice_duration_ms: None,
            file_name: None,
            is_pat_all: false,
            is_pat_self_mention: false,
            display_json: Vec::new(),
        }
    }

    fn ts_2025(month: u32, day: u32, hour: u32) -> i64 {
        fixed_offset(480)
            .with_ymd_and_hms(2025, month, day, hour, 0, 0)
            .single()
            .unwrap()
            .timestamp_millis()
    }

    #[test]
    fn test_parse_cny_and_platform() {
        assert_eq!(parse_cny_cents("￥520.00"), Some(52000));
        assert_eq!(parse_cny_cents("¥1,234.56"), Some(123456));
        assert_eq!(parse_cny_cents("0.00"), None);
        assert_eq!(extract_domain("https://www.bilibili.com/video/BV1"), Some("bilibili.com".to_string()));
        assert_eq!(classify_platform("mp.weixin.qq.com"), "微信公众号");
        assert_eq!(extract_file_extension("季度报告.PDF"), "pdf");
    }

    #[test]
    fn test_ledger_dedup_transfers() {
        let from = ts_2025(1, 1, 0);
        let to = fixed_offset(480).with_ymd_and_hms(2026, 1, 1, 0, 0, 0).single().unwrap().timestamp_millis();
        let conv = TargetConv { id: "wxid_a".into(), display_name: "阿甲".into() };
        let xml_send = "<msg><appmsg><wcpayinfo><paysubtype>1</paysubtype><transferid>T1</transferid><feedesc>￥520.00</feedesc></wcpayinfo></appmsg></msg>";
        let xml_recv_echo = "<msg><appmsg><wcpayinfo><paysubtype>3</paysubtype><transferid>T1</transferid><feedesc>￥520.00</feedesc></wcpayinfo></appmsg></msg>";
        let xml_dup = "<msg><appmsg><wcpayinfo><paysubtype>1</paysubtype><transferid>T1</transferid><feedesc>￥520.00</feedesc></wcpayinfo></appmsg></msg>";
        let msgs = vec![
            mk_msg(1, ts_2025(2, 14, 12), 2, "me", "transfer", "transfer", "[转账]", xml_send),
            mk_msg(2, ts_2025(2, 14, 12) + 1000, 1, "wxid_a", "transfer", "transfer", "[转账]", xml_recv_echo),
            mk_msg(3, ts_2025(2, 14, 12) + 2000, 2, "me", "transfer", "transfer", "[转账]", xml_dup),
        ];
        let raw = serialize_ledger_report(&[(conv, Ok(msgs))], 0, Some(from), Some(to), 480).unwrap();
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["overview"]["transfer_sent_count"], 1);
        assert_eq!(v["overview"]["transfer_sent_cents"], 52000);
        assert_eq!(v["overview"]["transfer_received_count"], 0);
        assert_eq!(v["highlights"]["special_amounts"][0]["amount_cents"], 52000);
        assert_eq!(v["monthly"].as_array().unwrap().len(), 12);
    }

    #[test]
    fn test_group_annual_and_empty_heatmap() {
        let conv = TargetConv { id: "room1@chatroom".into(), display_name: "核心群".into() };
        let empty_names = HashMap::new();
        let raw_empty = serialize_group_annual_report("room1@chatroom", &[(conv.clone(), Ok(vec![]))], None, None, 480, "me", "我", &empty_names).unwrap();
        let ve: Value = serde_json::from_slice(&raw_empty).unwrap();
        assert!(ve["heatmap"]["peak"].is_null());
        assert_eq!(ve["overview"]["total_messages"], 0);

        let msgs = vec![
            mk_msg(1, ts_2025(3, 1, 23), 1, "u1", "text", "text", "哈哈哈", ""),
            mk_msg(2, ts_2025(3, 1, 23) + 2000, 2, "me", "text", "text", "哈哈哈", ""),
            mk_msg(3, ts_2025(3, 1, 23) + 4000, 1, "u2", "text", "text", "哈哈哈", ""),
            mk_msg(4, ts_2025(3, 2, 23), 1, "u1", "text", "text", "晚安", ""),
        ];
        let mut names = HashMap::new();
        names.insert("u1".to_string(), "群友甲".to_string());
        let raw = serialize_group_annual_report("room1@chatroom", &[(conv, Ok(msgs))], None, None, 480, "me", "我", &names).unwrap();
        let v: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(v["algorithm_version"], "alpha-group-annual-v1");
        assert_eq!(v["overview"]["total_messages"], 4);
        assert_eq!(v["repeater"]["text"], "哈哈哈");
        assert_eq!(v["repeater"]["max_chain"], 3);
        assert_eq!(v["personas"]["night_owl"]["total_night_messages"], 4);
        assert_eq!(v["personas"]["night_owl"]["sender_id"], "u1");
        let senders = v["top_senders"].as_array().unwrap();
        let u1_row = senders.iter().find(|r| r["sender_id"] == "u1").unwrap();
        assert_eq!(u1_row["display_name"], "群友甲");
        let u2_row = senders.iter().find(|r| r["sender_id"] == "u2").unwrap();
        assert!(u2_row.get("display_name").is_none());
        assert_eq!(v["personas"]["night_owl"]["display_name"], "群友甲");
    }

    #[test]
    fn test_groups_chronicle_shares_circle() {
        let g1 = TargetConv { id: "g1@chatroom".into(), display_name: "工作群".into() };
        let gm = vec![mk_msg(1, ts_2025(5, 5, 10), 2, "me", "text", "text", "收到", "")];
        let raw_gs = serialize_groups_annual_report(&[(g1, Ok(gm))], None, None, 480, "me", "我").unwrap();
        let vgs: Value = serde_json::from_slice(&raw_gs).unwrap();
        assert_eq!(vgs["algorithm_version"], "alpha-groups-annual-v1");
        assert_eq!(vgs["rhythm"]["workday_messages"], 1);

        let p1 = TargetConv { id: "wxid_1".into(), display_name: "甲".into() };
        let p2 = TargetConv { id: "wxid_2".into(), display_name: "乙".into() };
        let m1 = vec![
            mk_msg(1, ts_2025(1, 2, 10), 2, "me", "text", "text", "晚安", ""),
            mk_msg(2, ts_2025(1, 3, 10), 2, "me", "text", "text", "晚安", ""),
            mk_msg(3, ts_2025(1, 4, 10), 1, "wxid_1", "link", "link", "文章", "<msg><appmsg><url>https://www.zhihu.com/question/1</url></appmsg></msg>"),
        ];
        let m2 = vec![
            mk_msg(1, ts_2025(1, 2, 11), 2, "me", "text", "text", "晚安", ""),
            mk_msg(2, ts_2025(1, 3, 11), 2, "me", "text", "text", "晚安", ""),
        ];
        let raw_ch = serialize_chronicle_report(&[(p1.clone(), Ok(m1.clone()))], 0, 480).unwrap();
        let vch: Value = serde_json::from_slice(&raw_ch).unwrap();
        assert_eq!(vch["overview"]["earliest_year"], 2025);
        assert!(vch["rhythm_shift"].is_null());

        let mut self_ids = HashSet::new();
        self_ids.insert("me".to_string());
        let pat_priv = mk_msg(
            4,
            ts_2025(1, 5, 10),
            3,
            "",
            "pat",
            "system",
            "",
            "<msg><patMsg><recordNum>2</recordNum><records><record><fromUser>me</fromUser><pattedUser>wxid_1</pattedUser></record><record><fromUser>wxid_1</fromUser><pattedUser>me</pattedUser></record></records></patMsg></msg>",
        );
        let pat_grp = mk_msg(
            5,
            ts_2025(1, 6, 10),
            3,
            "",
            "pat",
            "system",
            "",
            "<sysmsg type=\"patmsg\"><patMsg><fromUser>wxid_2</fromUser><pattedUser>me</pattedUser></patMsg></sysmsg>",
        );
        let mut m1_with_pat = m1.clone();
        m1_with_pat.push(pat_priv);
        let g_pat = TargetConv { id: "g_pat@chatroom".into(), display_name: "测试群".into() };
        let raw_sh = serialize_shares_report(
            &[(p1.clone(), Ok(m1_with_pat)), (g_pat, Ok(vec![pat_grp]))],
            &self_ids,
            0,
            None,
            None,
            480,
        )
        .unwrap();
        let vsh: Value = serde_json::from_slice(&raw_sh).unwrap();
        assert_eq!(vsh["links"]["top_platforms"][0]["platform"], "知乎");
        assert_eq!(vsh["pats"]["total"], 3);
        assert_eq!(vsh["pats"]["sent"], 1);
        assert_eq!(vsh["pats"]["received"], 1);
        assert_eq!(vsh["pats"]["group_pats"], 1);
        assert_eq!(vsh["pats"]["top_partners"][0]["conversation_id"], "wxid_1");
        assert_eq!(vsh["pats"]["top_partners"][0]["count"], 2);

        let mut fe = HashMap::new();
        fe.insert("wxid_1".to_string(), ts_2025(1, 2, 10));
        fe.insert("wxid_2".to_string(), ts_2025(1, 2, 11));
        let raw_ci = serialize_circle_report(&[(p1, Ok(m1)), (p2, Ok(m2))], &fe, None, None, 480).unwrap();
        let vci: Value = serde_json::from_slice(&raw_ci).unwrap();
        assert_eq!(vci["algorithm_version"], "alpha-circle-v1");
        assert_eq!(vci["members"].as_array().unwrap().len(), 2);
        assert_eq!(vci["shared_phrases"][0]["text"], "晚安");
    }
}
