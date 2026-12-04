//! Chart geometry, computed in Rust so templates only draw and tests can check it.

use crate::aggregate::TrendPoint;
use serde::Serialize;

/// `value` as a percentage of `max`, to one decimal, for bar widths.
pub fn percent(value: usize, max: usize) -> f64 {
    if max == 0 {
        return 0.0;
    }
    (value as f64 * 1000.0 / max as f64).round() / 10.0
}

/// The plot box of the line charts, in SVG user units (viewBox 0 0 600 200).
pub const LEFT: f64 = 40.0;
pub const RIGHT: f64 = 590.0;
pub const TOP: f64 = 20.0;
pub const BOTTOM: f64 = 170.0;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Marker {
    pub x: f64,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TrendChart {
    /// SVG polyline points for confirmed vulnerable and confirmed PQ programs.
    pub vulnerable: String,
    pub pq: String,
    /// Snapshots whose snapshot.json has a method note.
    pub markers: Vec<Marker>,
    /// The value of the top grid line.
    pub max: usize,
    pub first_date: String,
    pub last_date: String,
}

fn x_at(i: usize, n: usize) -> f64 {
    if n <= 1 {
        return (LEFT + RIGHT) / 2.0;
    }
    LEFT + (RIGHT - LEFT) * i as f64 / (n - 1) as f64
}

fn y_at(v: usize, max: usize) -> f64 {
    if max == 0 {
        return BOTTOM;
    }
    BOTTOM - (BOTTOM - TOP) * v as f64 / max as f64
}

fn points(values: &[usize], max: usize) -> String {
    values
        .iter()
        .enumerate()
        .map(|(i, &v)| format!("{:.1},{:.1}", x_at(i, values.len()), y_at(v, max)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Geometry for the trend chart; None when there are no snapshots.
pub fn trend_chart(trend: &[TrendPoint]) -> Option<TrendChart> {
    let (first, last) = (trend.first()?, trend.last()?);
    let max = trend.iter().map(|t| t.confirmed.max(t.pq_confirmed)).max().unwrap_or(0).max(1);
    let n = trend.len();
    Some(TrendChart {
        vulnerable: points(&trend.iter().map(|t| t.confirmed).collect::<Vec<_>>(), max),
        pq: points(&trend.iter().map(|t| t.pq_confirmed).collect::<Vec<_>>(), max),
        markers: trend
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.method_note.as_ref().map(|label| Marker { x: x_at(i, n), label: label.clone() }))
            .collect(),
        max,
        first_date: first.date.clone(),
        last_date: last.date.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(confirmed: usize, pq: usize, note: Option<&str>) -> TrendPoint {
        TrendPoint { date: "d".into(), confirmed, pq_confirmed: pq, method_note: note.map(String::from) }
    }

    #[test]
    fn percent_of_max() {
        assert_eq!(percent(5, 5), 100.0);
        assert_eq!(percent(1, 3), 33.3);
        assert_eq!(percent(0, 0), 0.0);
    }

    #[test]
    fn trend_geometry() {
        let c = trend_chart(&[point(2, 0, None), point(4, 1, Some("rules"))]).unwrap();
        assert_eq!(c.max, 4);
        assert_eq!(c.vulnerable, "40.0,95.0 590.0,20.0");
        assert_eq!(c.pq, "40.0,170.0 590.0,132.5");
        assert_eq!(c.markers, vec![Marker { x: 590.0, label: "rules".into() }]);
        assert!(trend_chart(&[]).is_none());
        // One snapshot: a single point in the middle, not a division by zero.
        assert_eq!(trend_chart(&[point(0, 0, None)]).unwrap().vulnerable, "315.0,170.0");
    }
}
