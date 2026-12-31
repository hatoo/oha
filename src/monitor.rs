use byte_unit::Byte;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use hyper::http;
use ratatui::{DefaultTerminal, crossterm};
use ratatui::{
    layout::{Constraint, Direction, Layout},
    style::{Color, Style},
    text::{Line, Span},
    widgets::{BarChart, Block, Borders, Gauge, Paragraph},
};
use std::collections::BTreeMap;

use crate::{
    client::{ClientError, RequestResult},
    printer::PrintConfig,
    result_data::ResultData,
    timescale::{TimeLabel, TimeScale},
    window::Window,
};

/// When the monitor ends
pub enum EndLine {
    /// After a duration
    Duration(std::time::Duration),
    /// After n query done
    NumQuery(usize),
}

struct ColorScheme {
    light_blue: Option<Color>,
    green: Option<Color>,
    yellow: Option<Color>,
}

impl ColorScheme {
    fn new() -> ColorScheme {
        ColorScheme {
            light_blue: None,
            green: None,
            yellow: None,
        }
    }

    fn set_colors(&mut self) {
        self.light_blue = Some(Color::Cyan);
        self.green = Some(Color::Green);
        self.yellow = Some(Color::Yellow);
    }
}

pub struct Monitor {
    pub print_config: PrintConfig,
    pub end_line: EndLine,
    /// All workers sends each result to this channel
    pub report_receiver: kanal::Receiver<Result<RequestResult, ClientError>>,
    // When started
    pub start: std::time::Instant,
    // Frame per second of TUI
    pub fps: std::num::NonZeroU32,
    pub disable_color: bool,
    pub time_unit: Option<TimeScale>,
}

struct IntoRawMode;

impl IntoRawMode {
    pub fn new() -> Result<(Self, DefaultTerminal), std::io::Error> {
        let terminal = ratatui::try_init()?;
        Ok((Self, terminal))
    }
}

impl Drop for IntoRawMode {
    fn drop(&mut self) {
        ratatui::restore();
    }
}

/// Number of requests that ended in each of the last `count` bars, newest first.
/// The newest bar covers `short_bin` seconds and the others cover `bin` seconds.
fn count_per_bar(
    results: &[RequestResult],
    now: std::time::Instant,
    short_bin: f64,
    bin: f64,
    count: usize,
) -> Vec<u64> {
    let bar = |r: &RequestResult| {
        let past = (now - r.end).as_secs_f64();
        if past <= short_bin {
            0
        } else {
            1 + ((past - short_bin) / bin) as usize
        }
    };

    let mut end = results.len();
    (0..count)
        .map(|i| {
            // Results are almost ordered by their end, so there is no need to read all of them
            let start = results[..end].partition_point(|r| bar(r) > i);
            let n = end - start;
            end = start;
            n as u64
        })
        .collect()
}

impl Monitor {
    pub async fn monitor(self) -> Result<(ResultData, PrintConfig), std::io::Error> {
        let (raw_mode, mut terminal) = IntoRawMode::new()?;

        // Return this when ends to application print summary
        // We must not read all data from this due to computational cost.
        let mut all: ResultData = Default::default();
        // stats for HTTP status
        let mut status_dist: BTreeMap<http::StatusCode, usize> = Default::default();

        // stats for the last timescale
        let mut window = Window::default();

        #[cfg(unix)]
        // Limit for number open files. eg. ulimit -n
        let nofile_limit = rlimit::getrlimit(rlimit::Resource::NOFILE);

        // None means auto timescale which depends on how long it takes
        let mut timescale_auto = self.time_unit;

        let mut colors = ColorScheme::new();
        if !self.disable_color {
            colors.set_colors();
        }

        let mut buf = Vec::new();
        loop {
            let frame_start = std::time::Instant::now();
            let is_disconnected = self.report_receiver.is_disconnected();

            let _ = self.report_receiver.drain_into(&mut buf);
            for report in buf.drain(..) {
                if let Ok(report) = report.as_ref() {
                    *status_dist.entry(report.status).or_default() += 1;
                }
                all.push(report);
            }

            if is_disconnected {
                break;
            }

            let now = std::time::Instant::now();
            let progress = match &self.end_line {
                EndLine::Duration(d) => {
                    ((now - self.start).as_secs_f64() / d.as_secs_f64()).clamp(0.0, 1.0)
                }
                EndLine::NumQuery(n) => (all.len() as f64 / *n as f64).clamp(0.0, 1.0),
            };

            let count = 32;

            // Make ms smallest timescale viewable for TUI
            let timescale = (if let Some(timescale) = timescale_auto {
                timescale
            } else {
                TimeScale::from_elapsed(self.start.elapsed())
            })
            .max(TimeScale::Millisecond);

            let bin = timescale.as_secs_f64();

            let short_bin = (now - self.start).as_secs_f64() % bin;
            let bar_num_req = count_per_bar(all.success(), now, short_bin, bin, count);

            window.update(all.success(), now, bin);

            let cols = bar_num_req
                .iter()
                .map(|x| x.to_string().chars().count())
                .max()
                .unwrap_or(0);

            let bar_num_req: Vec<(String, u64)> = bar_num_req
                .into_iter()
                .enumerate()
                .map(|(i, n)| {
                    (
                        {
                            let mut s = TimeLabel { x: i, timescale }.to_string();
                            if cols > s.len() {
                                for _ in 0..cols - s.len() {
                                    s.push(' ');
                                }
                            }
                            s
                        },
                        n,
                    )
                })
                .collect();

            let bar_num_req_str: Vec<(&str, u64)> =
                bar_num_req.iter().map(|(a, b)| (a.as_str(), *b)).collect();

            #[cfg(unix)]
            let nofile = std::fs::read_dir("/dev/fd").map(|dir| dir.count());

            terminal.draw(|f| {
                let row4 = Layout::default()
                    .direction(Direction::Vertical)
                    .constraints(
                        [
                            Constraint::Length(3),
                            Constraint::Length(9),
                            Constraint::Length(all.error_distribution().len() as u16 + 2),
                            Constraint::Fill(1),
                        ]
                        .as_ref(),
                    )
                    .split(f.area());

                let mid = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(50), Constraint::Percentage(50)].as_ref())
                    .split(row4[1]);

                let bottom = Layout::default()
                    .direction(Direction::Horizontal)
                    .constraints([Constraint::Percentage(50), Constraint::Percentage(50)].as_ref())
                    .split(row4[3]);

                let gauge_label = match &self.end_line {
                    EndLine::Duration(d) => format!(
                        "{} / {}",
                        humantime::Duration::from(std::time::Duration::from_secs(
                            (now - self.start).as_secs_f64() as u64
                        )),
                        humantime::Duration::from(*d)
                    ),
                    EndLine::NumQuery(n) => format!("{} / {}", all.len(), n),
                };
                let gauge = Gauge::default()
                    .block(Block::default().title("Progress").borders(Borders::ALL))
                    .gauge_style(Style::default().fg(colors.light_blue.unwrap_or(Color::White)))
                    .label(Span::raw(gauge_label))
                    .ratio(progress);
                f.render_widget(gauge, row4[0]);

                let stats_text = vec![
                    Line::from(format!("Requests : {}", window.len())),
                    Line::from(vec![Span::styled(
                        format!("Slowest: {:.4} secs", window.slowest(),),
                        Style::default().fg(colors.yellow.unwrap_or(Color::Reset)),
                    )]),
                    Line::from(vec![Span::styled(
                        format!("Fastest: {:.4} secs", window.fastest(),),
                        Style::default().fg(colors.green.unwrap_or(Color::Reset)),
                    )]),
                    Line::from(vec![Span::styled(
                        format!("Average: {:.4} secs", window.average(),),
                        Style::default().fg(colors.light_blue.unwrap_or(Color::Reset)),
                    )]),
                    Line::from(format!(
                        "First byte (avg): {:.4} secs",
                        window.average_first_byte()
                    )),
                    Line::from(format!(
                        "Data: {:.2}",
                        Byte::from_u64(window.total_bytes())
                            .get_appropriate_unit(byte_unit::UnitType::Binary)
                    )),
                    #[cfg(unix)]
                    // Note: Windows can open 255 * 255 * 255 files. So not showing on windows is OK.
                    Line::from(format!(
                        "Number of open files: {} / {}",
                        nofile
                            .map(|c| c.to_string())
                            .unwrap_or_else(|_| "Error".to_string()),
                        nofile_limit
                            .as_ref()
                            .map(|(s, _h)| s.to_string())
                            .unwrap_or_else(|_| "Unknown".to_string())
                    )),
                ];
                let stats_title = format!("Stats for last {timescale}");
                let stats = Paragraph::new(stats_text).block(
                    Block::default()
                        .title(Span::raw(stats_title))
                        .borders(Borders::ALL),
                );
                f.render_widget(stats, mid[0]);

                let mut status_v: Vec<(http::StatusCode, usize)> =
                    status_dist.clone().into_iter().collect();
                status_v.sort_by_key(|t| std::cmp::Reverse(t.1));

                let stats2_text = status_v
                    .into_iter()
                    .map(|(status, count)| {
                        Line::from(format!("[{}] {} responses", status.as_str(), count))
                    })
                    .collect::<Vec<_>>();
                let stats2 = Paragraph::new(stats2_text).block(
                    Block::default()
                        .title("Status code distribution")
                        .borders(Borders::ALL),
                );
                f.render_widget(stats2, mid[1]);

                let mut error_v: Vec<(String, usize)> =
                    all.error_distribution().clone().into_iter().collect();
                error_v.sort_by_key(|t| std::cmp::Reverse(t.1));
                let errors_text = error_v
                    .into_iter()
                    .map(|(e, count)| Line::from(format!("[{count}] {e}")))
                    .collect::<Vec<_>>();
                let errors = Paragraph::new(errors_text).block(
                    Block::default()
                        .title("Error distribution")
                        .borders(Borders::ALL),
                );
                f.render_widget(errors, row4[2]);

                let title = format!(
                    "Requests / past {}{}. press -/+/a to change",
                    timescale,
                    if timescale_auto.is_none() {
                        " (auto)"
                    } else {
                        ""
                    }
                );

                let barchart = BarChart::default()
                    .block(
                        Block::default()
                            .title(Span::raw(title))
                            .style(
                                Style::default()
                                    .fg(colors.green.unwrap_or(Color::Reset))
                                    .bg(Color::Reset),
                            )
                            .borders(Borders::ALL),
                    )
                    .data(bar_num_req_str.as_slice())
                    .bar_width(
                        bar_num_req
                            .iter()
                            .map(|(s, _)| s.chars().count())
                            .max()
                            .map(|w| w + 2)
                            .unwrap_or(1) as u16,
                    );
                f.render_widget(barchart, bottom[0]);

                let resp_histo_width = 7;
                let resp_histo_data: Vec<(String, u64)> = {
                    let bins = if bottom[1].width < 2 {
                        0
                    } else {
                        (bottom[1].width as usize - 2) / (resp_histo_width + 1)
                    }
                    .max(2);
                    window
                        .histogram(all.success(), bins)
                        .into_iter()
                        .map(|(label, v)| (format!("{label:.4}"), v as u64))
                        .collect()
                };

                let resp_histo_data_str: Vec<(&str, u64)> = resp_histo_data
                    .iter()
                    .map(|(l, v)| (l.as_str(), *v))
                    .collect();

                let resp_histo = BarChart::default()
                    .block(
                        Block::default()
                            .title("Response time histogram")
                            .style(
                                Style::default()
                                    .fg(colors.yellow.unwrap_or(Color::Reset))
                                    .bg(Color::Reset),
                            )
                            .borders(Borders::ALL),
                    )
                    .data(resp_histo_data_str.as_slice())
                    .bar_width(resp_histo_width as u16);
                f.render_widget(resp_histo, bottom[1]);
            })?;

            while crossterm::event::poll(std::time::Duration::from_secs(0))? {
                match crossterm::event::read()? {
                    Event::Key(KeyEvent {
                        code: KeyCode::Char('+'),
                        ..
                    }) => {
                        // Make ms the smallest timescale viewable in TUI
                        timescale_auto = Some(timescale.dec().max(TimeScale::Millisecond))
                    }
                    Event::Key(KeyEvent {
                        code: KeyCode::Char('-'),
                        ..
                    }) => timescale_auto = Some(timescale.inc()),
                    Event::Key(KeyEvent {
                        code: KeyCode::Char('a'),
                        ..
                    }) => {
                        if timescale_auto.is_some() {
                            timescale_auto = None;
                        } else {
                            timescale_auto = Some(timescale)
                        }
                    }
                    // User pressed q or ctrl-c
                    Event::Key(KeyEvent {
                        code: KeyCode::Char('q'),
                        ..
                    })
                    | Event::Key(KeyEvent {
                        code: KeyCode::Char('c'),
                        modifiers: KeyModifiers::CONTROL,
                        ..
                    }) => {
                        drop(terminal);
                        drop(raw_mode);
                        let _ = crate::printer::print_result(
                            self.print_config,
                            self.start,
                            &all,
                            now - self.start,
                        );
                        std::process::exit(libc::EXIT_SUCCESS);
                    }
                    _ => (),
                }
            }

            let per_frame = std::time::Duration::from_secs(1) / self.fps.get();
            let elapsed = frame_start.elapsed();
            if per_frame > elapsed {
                tokio::time::sleep(per_frame - elapsed).await;
            }
        }
        Ok((all, self.print_config))
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use rand::SeedableRng;

    use super::*;

    fn results(ends: impl Iterator<Item = Instant>) -> Vec<RequestResult> {
        ends.map(|end| RequestResult {
            rng: SeedableRng::seed_from_u64(0),
            start_latency_correction: None,
            start: end,
            connection_time: None,
            first_byte: None,
            end,
            status: http::StatusCode::OK,
            len_bytes: 0,
        })
        .collect()
    }

    #[test]
    fn test_count_per_bar() {
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        // Requests end at 100ms, 1100ms, 1200ms, 3100ms, 3200ms and 3300ms
        let results = results([100, 1100, 1200, 3100, 3200, 3300].into_iter().map(at));

        assert_eq!(
            count_per_bar(&results, at(3500), 0.5, 1.0, 5),
            [3, 0, 2, 1, 0]
        );
        // Older requests than the last bar are left out
        assert_eq!(count_per_bar(&results, at(3500), 0.5, 1.0, 3), [3, 0, 2]);
        // The newest bar has only just begun
        assert_eq!(count_per_bar(&results, at(4000), 0.0, 1.0, 2), [0, 3]);
        assert_eq!(count_per_bar(&[], at(4000), 0.0, 1.0, 2), [0, 0]);
    }

    #[test]
    fn test_count_per_bar_counts_every_request() {
        let start = Instant::now();
        let results = results((0..10_000).map(|i| start + Duration::from_micros(i * 137)));
        let now = start + Duration::from_secs(2);

        for bin in [0.01, 0.1, 1.0, 10.0] {
            let short_bin = 2.0 % bin;
            let mut expected = vec![0u64; 32];
            for r in &results {
                let past = (now - r.end).as_secs_f64();
                let i = if past <= short_bin {
                    0
                } else {
                    1 + ((past - short_bin) / bin) as usize
                };
                if i < expected.len() {
                    expected[i] += 1;
                }
            }
            assert_eq!(count_per_bar(&results, now, short_bin, bin, 32), expected);
        }
    }
}
