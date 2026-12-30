//! Backoff for read-only Jira requests.

use std::time::{Duration, SystemTime};

use reqwest::{header::RETRY_AFTER, Response, StatusCode};

const MAX_DELAY: Duration = Duration::from_secs(60);

pub fn read_retry_delay(
    result: &Result<Response, reqwest::Error>,
    base_delay: Duration,
    retry: u32,
) -> Option<Duration> {
    let server_delay = match result {
        Ok(response)
            if matches!(
                response.status(),
                StatusCode::TOO_MANY_REQUESTS
                    | StatusCode::BAD_GATEWAY
                    | StatusCode::SERVICE_UNAVAILABLE
                    | StatusCode::GATEWAY_TIMEOUT
            ) =>
        {
            response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| parse_retry_after(value, SystemTime::now()))
        }
        Err(error) if error.is_timeout() || error.is_connect() => None,
        _ => return None,
    };

    retry_delay(base_delay, retry, server_delay, rand::random::<f64>())
}

fn retry_delay(
    base_delay: Duration,
    retry: u32,
    server_delay: Option<Duration>,
    jitter_fraction: f64,
) -> Option<Duration> {
    let server_delay = server_delay.unwrap_or_default();
    if server_delay > MAX_DELAY {
        return None;
    }

    let backoff = base_delay.saturating_mul(1 << retry.min(31)).min(MAX_DELAY);
    let jitter = backoff.mul_f64(jitter_fraction / 2.0);
    Some((backoff.max(server_delay) + jitter).min(MAX_DELAY))
}

pub fn parse_retry_after(value: &str, now: SystemTime) -> Option<Duration> {
    let value = value.trim();
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Some(Duration::from_secs(value.parse().unwrap_or(u64::MAX)));
    }

    let time = httpdate::parse_http_date(value).ok()?;
    Some(time.duration_since(now).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_seconds_future_and_past_http_dates() {
        let date = "Sun, 06 Nov 1994 08:49:37 GMT";
        let reference = httpdate::parse_http_date(date).unwrap();

        assert_eq!(
            parse_retry_after(" 9 ", reference),
            Some(Duration::from_secs(9))
        );
        assert_eq!(
            parse_retry_after(date, reference - Duration::from_secs(4)),
            Some(Duration::from_secs(4))
        );
        assert_eq!(
            parse_retry_after(date, reference + Duration::from_secs(4)),
            Some(Duration::ZERO)
        );
        assert_eq!(parse_retry_after("unavailable", reference), None);
        assert_eq!(
            parse_retry_after("999999999999999999999999", reference),
            Some(Duration::from_secs(u64::MAX))
        );
    }

    #[test]
    fn applies_jitter_without_retrying_before_the_server_delay() {
        let base = Duration::from_secs(1);
        assert_eq!(
            retry_delay(base, 2, None, 0.5),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            retry_delay(base, 2, Some(Duration::from_secs(10)), 0.5),
            Some(Duration::from_secs(11))
        );
        assert_eq!(retry_delay(base, u32::MAX, None, 0.5), Some(MAX_DELAY));
        assert_eq!(retry_delay(base, 0, Some(MAX_DELAY + base), 0.5), None);
    }
}
