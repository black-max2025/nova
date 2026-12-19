//! Deterministic Arabic/English time-phrase parser for reminders ("in five minutes", "بعد خمس دقائق",
//! "tomorrow at 9", "بكرة الساعة 9 مساء", "2026-12-20 09:30"). Pure: takes the current UTC time and the user's UTC
//! offset, returns a UTC unix timestamp. The model passes the user's own phrase; this is the single source of truth
//! for turning it into a due time, so small models cannot get the arithmetic wrong.

#[derive(Debug, Clone, PartialEq)]
pub struct When {
    pub due: i64,
    /// "relative" or "absolute" (for the confirmation shown to the user).
    pub kind: &'static str,
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Local calendar date of a UTC timestamp for a given offset (minutes east of UTC).
pub fn local_ymd(ts: i64, off_min: i64) -> (i64, i64, i64) {
    civil_from_days((ts + off_min * 60).div_euclid(86400))
}

pub fn format_local(ts: i64, off_min: i64) -> String {
    let l = ts + off_min * 60;
    let (y, m, d) = civil_from_days(l.div_euclid(86400));
    let s = l.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}",
        s / 3600,
        (s % 3600) / 60
    )
}

fn normalize(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        let c = match ch {
            '٠'..='٩' => char::from(b'0' + (ch as u32 - '٠' as u32) as u8),
            '۰'..='۹' => char::from(b'0' + (ch as u32 - '۰' as u32) as u8),
            'أ' | 'إ' | 'آ' => 'ا',
            'ى' => 'ي',
            'ة' => 'ه',
            '\u{064B}'..='\u{0652}' | 'ـ' => continue, // tashkeel, tatweel
            '،' | ',' | '.' | '؟' | '?' | '!' => ' ',
            c => c.to_lowercase().next().unwrap_or(c),
        };
        out.push(c);
    }
    // keep ':' for hh:mm; collapse whitespace
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

const WORDS: &[(&str, i64)] = &[
    ("zero", 0),
    ("one", 1),
    ("two", 2),
    ("three", 3),
    ("four", 4),
    ("five", 5),
    ("six", 6),
    ("seven", 7),
    ("eight", 8),
    ("nine", 9),
    ("ten", 10),
    ("eleven", 11),
    ("twelve", 12),
    ("fifteen", 15),
    ("twenty", 20),
    ("thirty", 30),
    ("forty", 40),
    ("forty five", 45),
    ("fortyfive", 45),
    ("sixty", 60),
    ("an", 1),
    ("a", 1),
    ("واحد", 1),
    ("واحده", 1),
    ("اثنين", 2),
    ("اثنان", 2),
    ("ثنتين", 2),
    ("ثلاث", 3),
    ("ثلاثه", 3),
    ("اربع", 4),
    ("اربعه", 4),
    ("خمس", 5),
    ("خمسه", 5),
    ("ست", 6),
    ("سته", 6),
    ("سبع", 7),
    ("سبعه", 7),
    ("ثماني", 8),
    ("ثمان", 8),
    ("ثمانيه", 8),
    ("تسع", 9),
    ("تسعه", 9),
    ("عشر", 10),
    ("عشره", 10),
    ("احد عشر", 11),
    ("اثنا عشر", 12),
    ("خمسه عشر", 15),
    ("خمس عشره", 15),
    ("عشرين", 20),
    ("ثلاثين", 30),
    ("اربعين", 40),
    ("خمسه واربعين", 45),
    ("ستين", 60),
];

fn number_at(toks: &[&str], i: usize) -> Option<(i64, usize)> {
    // longest match first (up to 3 tokens), digits first
    if let Some(t) = toks.get(i) {
        if let Ok(n) = t.parse::<i64>() {
            return Some((n, 1));
        }
    }
    for len in (1..=3).rev() {
        if i + len <= toks.len() {
            let phrase = toks[i..i + len].join(" ");
            if let Some((_, v)) = WORDS.iter().find(|(w, _)| *w == phrase) {
                return Some((*v, len));
            }
        }
    }
    None
}

fn unit_secs(t: &str) -> Option<i64> {
    let t = t.trim_start_matches('و');
    match t {
        "second" | "seconds" | "sec" | "secs" | "s" | "ثانيه" | "ثواني" | "ثانيتين" => {
            Some(1)
        }
        "minute" | "minutes" | "min" | "mins" | "m" | "دقيقه" | "دقائق" | "دقايق" | "دقيقتين"
        | "دقيقة" => Some(60),
        "hour" | "hours" | "hr" | "hrs" | "h" | "ساعه" | "ساعات" | "ساعتين" => {
            Some(3600)
        }
        "day" | "days" | "يوم" | "ايام" | "يومين" => Some(86400),
        _ => None,
    }
}

fn relative(toks: &[&str], now: i64) -> Option<i64> {
    // English: "in <n> <unit>" / Arabic: "بعد <n> <unit>"; also "in half an hour", "بعد نصف ساعه", "بعد ربع ساعه", "after 10 min"
    let start = toks
        .iter()
        .position(|t| matches!(*t, "in" | "after" | "within" | "بعد" | "خلال"))?;
    let rest = &toks[start + 1..];
    let mut total = 0i64;
    let mut i = 0;
    while i < rest.len() {
        let t = rest[i];
        if matches!(t, "half" | "نصف") {
            let mut j = i + 1;
            if rest.get(j) == Some(&"an") || rest.get(j) == Some(&"a") {
                j += 1;
            }
            if let Some(u) = rest.get(j).and_then(|u| unit_secs(u)) {
                total += u / 2;
                i = j + 1;
                continue;
            }
        }
        if matches!(t, "quarter" | "ربع") {
            let mut j = i + 1;
            if rest.get(j) == Some(&"of") {
                j += 1;
            }
            if rest.get(j) == Some(&"an") {
                j += 1;
            }
            if let Some(u) = rest.get(j).and_then(|u| unit_secs(u)) {
                total += u / 4;
                i = j + 1;
                continue;
            }
        }
        if let Some((n, used)) = number_at(rest, i) {
            if let Some(u) = rest.get(i + used).and_then(|u| unit_secs(u)) {
                total += n * u;
                i += used + 1;
                continue;
            }
        }
        // dual/bare units: "بعد ساعه", "بعد ساعتين", "in an hour"
        if let Some(u) = unit_secs(t) {
            let n = if matches!(t, "ساعتين" | "دقيقتين" | "يومين" | "ثانيتين")
            {
                2
            } else {
                1
            };
            total += n * u;
            i += 1;
            continue;
        }
        if matches!(t, "و" | "and" | "من" | "الان") {
            i += 1;
            continue;
        }
        i += 1;
    }
    (total > 0).then_some(now + total)
}

fn is_pm(toks: &[&str]) -> Option<bool> {
    for t in toks {
        if t.len() > 2 && t.as_bytes()[0].is_ascii_digit() {
            if t.ends_with("pm") {
                return Some(true);
            }
            if t.ends_with("am") {
                return Some(false);
            }
        }
        match *t {
            "pm" | "p.m" | "مساء" | "مساءا" | "عصرا" | "ليلا" | "بالليل" | "العصر" | "المغرب"
            | "tonight" | "evening" | "afternoon" => return Some(true),
            "am" | "a.m" | "صباحا" | "الصبح" | "صباح" | "الفجر" | "morning" => {
                return Some(false)
            }
            _ => {}
        }
    }
    None
}

fn parse_hm(toks: &[&str]) -> Option<(i64, i64, Option<bool>)> {
    // hh:mm or hh / "9pm" / "الساعه 9" / "at 9"
    let pm = is_pm(toks);
    for (i, t) in toks.iter().enumerate() {
        let t = t.trim_end_matches("pm").trim_end_matches("am");
        if let Some((h, m)) = t.split_once(':') {
            if let (Ok(h), Ok(m)) = (h.parse::<i64>(), m.parse::<i64>()) {
                if h <= 24 && m < 60 {
                    return Some((h, m, pm));
                }
            }
        }
        let marked = matches!(
            toks.get(i.wrapping_sub(1)),
            Some(&"at") | Some(&"الساعه") | Some(&"الساعة") | Some(&"على")
        ) || toks[i].ends_with("pm")
            || toks[i].ends_with("am");
        if marked {
            if let Ok(h) = t.parse::<i64>() {
                if h <= 24 {
                    let mut m = 0;
                    // "الساعه 9 ونص" / "9 and a half" / "9 والربع"
                    if let Some(n) = toks.get(i + 1) {
                        if matches!(*n, "ونص" | "ونصف" | "و نصف") {
                            m = 30;
                        } else if matches!(*n, "والربع" | "وربع") {
                            m = 15;
                        }
                    }
                    return Some((h, m, pm));
                }
            }
            if let Some((h, _)) = number_at(toks, i) {
                if h <= 24 {
                    return Some((h, 0, pm));
                }
            }
        }
    }
    None
}

pub fn parse_when(text: &str, now: i64, off_min: i64) -> Option<When> {
    let n = normalize(text);
    let toks: Vec<&str> = n.split(' ').filter(|t| !t.is_empty()).collect();
    if toks.is_empty() {
        return None;
    }
    if let Some(due) = relative(&toks, now) {
        return Some(When {
            due,
            kind: "relative",
        });
    }
    // ISO-like absolute: 2026-12-20 09:30 / 2026-12-20T09:30
    for t in &toks {
        let t = t.replace('t', " ");
        let (d, tm) = t
            .split_once(' ')
            .map_or((t.as_str(), None), |(a, b)| (a, Some(b)));
        let p: Vec<&str> = d.split('-').collect();
        if p.len() == 3 {
            if let (Ok(y), Ok(m), Ok(dd)) = (
                p[0].parse::<i64>(),
                p[1].parse::<i64>(),
                p[2].parse::<i64>(),
            ) {
                if (1..=12).contains(&m) && (1..=31).contains(&dd) && y > 2000 {
                    let (h, mi) = tm
                        .or_else(|| toks.iter().find(|x| x.contains(':')).copied())
                        .and_then(|x| x.split_once(':'))
                        .and_then(|(a, b)| Some((a.parse::<i64>().ok()?, b.parse::<i64>().ok()?)))
                        .unwrap_or((9, 0));
                    let local = days_from_civil(y, m, dd) * 86400 + h * 3600 + mi * 60;
                    return Some(When {
                        due: local - off_min * 60,
                        kind: "absolute",
                    });
                }
            }
        }
    }
    let day_words = |w: &str| matches!(w, "tomorrow" | "بكره" | "غدا" | "بكرا");
    let tomorrow = toks.iter().any(|t| day_words(t));
    let day_after = toks.iter().any(|t| matches!(*t, "بعد"))
        && toks.iter().any(|t| matches!(*t, "بكره" | "غدا"));
    let today = toks
        .iter()
        .any(|t| matches!(*t, "today" | "tonight" | "اليوم" | "الليله"));
    let (h, m, pm) = parse_hm(&toks)?;
    let mut hour = h;
    match pm {
        Some(true) if hour < 12 => hour += 12,
        Some(false) if hour == 12 => hour = 0,
        _ => {}
    }
    let (y, mo, d) = local_ymd(now, off_min);
    let mut day = days_from_civil(y, mo, d);
    if tomorrow {
        day += if day_after { 2 } else { 1 };
    }
    let mut due = day * 86400 + hour * 3600 + m * 60 - off_min * 60;
    if !tomorrow && due <= now {
        if today {
            return None; // explicitly "today" but already past: let the caller ask
        }
        // bare clock time without a day and without am/pm: if the 24h reading is past, use the next occurrence
        due += 86400;
    }
    Some(When {
        due,
        kind: "absolute",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    // 2026-12-19 10:00 local (UTC+2) = 08:00 UTC
    const NOW: i64 = 1_797_667_200; // 2026-12-19T08:00:00Z
    const OFF: i64 = 120;

    fn due(s: &str) -> Option<i64> {
        parse_when(s, NOW, OFF).map(|w| w.due)
    }
    fn local(s: &str) -> String {
        format_local(due(s).unwrap_or_else(|| panic!("no parse: {s}")), OFF)
    }

    #[test]
    fn now_constant_is_what_the_tests_assume() {
        assert_eq!(format_local(NOW, OFF), "2026-12-19 10:00");
    }

    #[test]
    fn relative_english_and_arabic() {
        for (s, secs) in [
            ("in 5 minutes", 300),
            ("Remind me in five minutes", 300),
            ("in an hour", 3600),
            ("in half an hour", 1800),
            ("in 2 hours and 30 minutes", 9000),
            ("after ten minutes", 600),
            ("بعد خمس دقائق", 300),
            ("فكرني بعد خمس دقائق", 300),
            ("بعد ٥ دقائق", 300),
            ("بعد ساعة", 3600),
            ("بعد ساعتين", 7200),
            ("بعد نصف ساعة", 1800),
            ("بعد ربع ساعة", 900),
            ("بعد ثلاث ساعات", 10800),
            ("بعد عشرين دقيقة", 1200),
            ("بعد 30 ثانية", 30),
        ] {
            assert_eq!(due(s), Some(NOW + secs), "{s}");
        }
    }

    #[test]
    fn absolute_english_and_arabic() {
        assert_eq!(local("tomorrow at 9"), "2026-12-20 09:00");
        assert_eq!(local("tomorrow at 9:30 pm"), "2026-12-20 21:30");
        assert_eq!(local("tomorrow at 9pm"), "2026-12-20 21:00");
        assert_eq!(local("today at 17:00"), "2026-12-19 17:00");
        assert_eq!(local("ذكرني بكرة الساعة 9"), "2026-12-20 09:00");
        assert_eq!(local("بكرة الساعة ٩ مساء"), "2026-12-20 21:00");
        assert_eq!(local("غدا الساعة 8 صباحا"), "2026-12-20 08:00");
        assert_eq!(local("اليوم الساعة 5 مساء"), "2026-12-19 17:00");
        assert_eq!(local("2026-12-25 08:15"), "2026-12-25 08:15");
        assert_eq!(local("at 9"), "2026-12-20 09:00"); // 09:00 already passed today -> next occurrence
        assert_eq!(local("at 11:30"), "2026-12-19 11:30");
    }

    #[test]
    fn nonsense_and_past_today_are_rejected() {
        assert_eq!(due("remind me about nothing"), None);
        assert_eq!(due(""), None);
        assert_eq!(due("today at 9"), None, "explicitly today but already past");
    }

    #[test]
    fn civil_roundtrip() {
        for ts in [0i64, 86400 * 365, NOW, 4_102_444_800] {
            let (y, m, d) = local_ymd(ts, 0);
            assert_eq!(days_from_civil(y, m, d) * 86400, ts - ts.rem_euclid(86400));
        }
    }
}
