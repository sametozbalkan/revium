//! Write a fresh passive fixture without replacing existing data.
#[path = "../tests/support/mod.rs"]
mod support;

use std::io::Write;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .ok_or_else(|| std::io::Error::other("expected a new output path"))?;
    let bytes = match (args.next(), args.next()) {
        (Some(flag), None) if flag == "--halves" || flag == "--halves-pe" => {
            support::preview::halves(flag == "--halves-pe")
        }
        (Some(flag), None) if flag == "--record" || flag == "--record-pe" => {
            support::preview::record(flag == "--record-pe")
        }
        (Some(flag), None) if flag == "--tally" || flag == "--tally-pe" => {
            support::preview::tally(flag == "--tally-pe")
        }
        (Some(flag), None) if flag == "--ledger" || flag == "--ledger-pe" => {
            support::preview::ledger(flag == "--ledger-pe")
        }
        (Some(flag), None) if flag == "--stride" || flag == "--stride-pe" => {
            support::preview::stride(flag == "--stride-pe")
        }
        (Some(flag), None) if flag == "--base-flow" || flag == "--base-flow-pe" => {
            support::preview::base_flow(flag == "--base-flow-pe", false)
        }
        (Some(flag), None) if flag == "--conflict" || flag == "--conflict-pe" => {
            support::preview::base_flow(flag == "--conflict-pe", true)
        }
        (Some(flag), None) if flag == "--update" || flag == "--update-pe" => {
            support::preview::update(flag == "--update-pe")
        }
        (Some(flag), None) if flag == "--relay" || flag == "--relay-pe" => {
            support::preview::relay(flag == "--relay-pe")
        }
        (Some(flag), None) if flag == "--palette" || flag == "--palette-pe" => {
            support::preview::palette(flag == "--palette-pe")
        }
        (Some(flag), None) if flag == "--lanes" || flag == "--lanes-pe" => {
            support::preview::lanes(flag == "--lanes-pe")
        }
        (Some(flag), None) if flag == "--range" || flag == "--range-pe" => {
            support::preview::range(flag == "--range-pe")
        }
        (Some(flag), None) if flag == "--frame" || flag == "--frame-pe" => {
            support::preview::frame(flag == "--frame-pe")
        }
        (Some(flag), None) if flag == "--frame-call" || flag == "--frame-call-pe" => {
            support::preview::frame_call(flag == "--frame-call-pe")
        }
        (None, None) => support::specimen(),
        (Some(flag), None) if flag == "--stripped" => support::stripped_specimen(),
        (Some(flag), None) if flag == "--preview-elf" => support::preview::elf_specimen(),
        (Some(flag), None) if flag == "--preview-pe" => support::preview::pe_specimen(),
        (Some(flag), None) if flag == "--wide" => support::preview::wide_specimen(1023),
        (Some(flag), None) if flag == "--diamond" => support::preview::diamond(false),
        (Some(flag), None) if flag == "--diamond-pe" => support::preview::diamond(true),
        (Some(flag), None) if flag == "--countdown" || flag == "--countdown-pe" => {
            support::preview::countdown(flag == "--countdown-pe")
        }
        (Some(flag), None) if flag == "--saved-word" || flag == "--saved-word-pe" => {
            support::preview::saved_word(flag == "--saved-word-pe")
        }
        (Some(flag), None) if flag == "--sum-loop" || flag == "--sum-loop-pe" => {
            support::preview::sum_loop(flag == "--sum-loop-pe")
        }
        (Some(flag), None) if flag == "--local-word" || flag == "--local-word-pe" => {
            support::preview::local_word(flag == "--local-word-pe")
        }
        (Some(flag), None) if flag == "--leaf" || flag == "--leaf-pe" => {
            support::preview::leaf(flag == "--leaf-pe")
        }
        (Some(flag), None) if flag == "--fields" || flag == "--fields-pe" => {
            support::preview::fields(flag == "--fields-pe")
        }
        (Some(flag), None) if flag == "--cases" || flag == "--cases-pe" => {
            support::preview::cases(flag == "--cases-pe")
        }
        (Some(flag), None) if flag == "--grid" || flag == "--grid-pe" => {
            support::preview::grid(flag == "--grid-pe")
        }
        (Some(flag), None) if flag == "--latches" || flag == "--latches-pe" => {
            support::preview::latches(flag == "--latches-pe")
        }
        (Some(flag), None) if flag == "--invariant" || flag == "--invariant-pe" => {
            support::preview::invariant(flag == "--invariant-pe")
        }
        (Some(flag), None) if flag == "--blend" || flag == "--blend-pe" => {
            support::preview::blend(flag == "--blend-pe")
        }
        (Some(flag), None) if flag == "--weights" || flag == "--weights-pe" => {
            support::preview::weights(flag == "--weights-pe")
        }
        _ => {
            return Err(std::io::Error::other(
                "usage: make_fixture OUTPUT [--stripped|--preview-elf|--preview-pe|--wide|--diamond|--diamond-pe|--sum-loop|--sum-loop-pe|--local-word|--local-word-pe|--countdown|--countdown-pe|--saved-word|--saved-word-pe|--leaf[-pe]|--fields[-pe]|--cases[-pe]|--grid[-pe]|--latches[-pe]|--invariant[-pe]|--blend[-pe]|--weights[-pe]|--halves[-pe]|--record[-pe]|--relay[-pe]|--palette[-pe]|--lanes[-pe]|--range[-pe]|--frame[-pe]|--frame-call[-pe]|--tally[-pe]|--ledger[-pe]|--stride[-pe]|--update[-pe]|--base-flow[-pe]|--conflict[-pe]]",
            ));
        }
    };
    std::fs::File::create_new(path)?.write_all(&bytes)
}
