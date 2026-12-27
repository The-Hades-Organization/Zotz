//! The hook API is a stable surface (docs/stability.md). This file uses it the way a hook author does: when it
//! stops compiling, hooks written for an earlier version stop too.

use std::sync::Arc;
use std::time::Duration;

use zotz_sim::{
    Call, ConnectionUpgrade, DeviceStream, Fleet, HookReply, Hooks, NoHooks, Rejection, ReplyEdit, SessionClosed,
    SessionOpened, Simulator, StreamCommand, StreamItem, StreamSource, UpgradeReply, UpgradedConnection, WriteDecision,
};

struct Ticks(u8);

impl StreamSource for Ticks {
    fn next_item(&mut self) -> Option<StreamItem> {
        self.0 = self.0.checked_sub(1)?;
        let item = StreamItem::new(Duration::from_millis(40), vec![b'T', self.0]);
        assert!(item.wait > Duration::ZERO && !item.bytes.is_empty());
        Some(item)
    }
}

struct Echo;

impl UpgradedConnection for Echo {
    fn on_bytes(&mut self, input: &mut Vec<u8>) -> UpgradeReply {
        match input.first() {
            None => UpgradeReply::nothing(),
            Some(0) => UpgradeReply::close(Vec::new()),
            Some(_) => UpgradeReply::send(std::mem::take(input)),
        }
    }
}

struct Behavior;

impl Hooks for Behavior {
    fn session_opened(&self, opened: SessionOpened) {
        let _: u64 = opened.session;
    }

    fn session_closed(&self, closed: SessionClosed<'_>) {
        let _: (u64, u64, u64) = (closed.session, closed.unknown_requests, closed.sent_unprompted);
        let _: Option<&str> = closed.conversation_state;
    }

    fn on_write(&self, call: &Call<'_>) -> WriteDecision {
        let _: (u64, Option<usize>) = (call.session, call.instance);
        let _: (&str, Option<&str>) = (call.message_type, call.conversation_state);
        let _: (&[u8], &[u8]) = (call.request, call.draft);
        let _: Option<&str> = call.request_type();
        match (call.request_field("level"), call.draft_field("status")) {
            (Some([9, ..]), _) => WriteDecision::Reject(Rejection::silent("level out of range")),
            (Some([8, ..]), _) => WriteDecision::Reject(Rejection::with_reply("busy", "refused", vec![0xff])),
            _ => WriteDecision::Accept,
        }
    }

    fn before_respond(&self, _call: &Call<'_>, edit: &mut ReplyEdit) {
        edit.set_field("status", vec![1])
            .set_json("$.temp", "42")
            .delay(Duration::from_millis(5))
            .start_stream(DeviceStream::new("ticks", Ticks(3)))
            .stop_stream()
            .upgrade_connection(ConnectionUpgrade::new("echo", Echo));
        edit.replace_all(vec![1, 2]).suppress();
    }

    fn on_spontaneous(&self, _call: &Call<'_>, edit: &mut ReplyEdit) {
        edit.suppress();
    }

    fn answer_unknown(&self, _call: &Call<'_>) -> Option<HookReply> {
        Some(
            HookReply::new("late", vec![1])
                .after(Duration::from_secs(1))
                .with_stream(DeviceStream::new("ticks", Ticks(1)))
                .upgrading(ConnectionUpgrade::new("echo", Echo)),
        )
    }
}

#[test]
fn the_hook_api_of_earlier_versions_still_builds() {
    let hooks: [&dyn Hooks; 2] = [&Behavior, &NoHooks];
    for hook in hooks {
        hook.session_opened(SessionOpened { session: 1 });
    }
    let mut edit = ReplyEdit::default();
    edit.set_field("status", vec![1]);
    assert_ne!(edit, ReplyEdit::default());

    let reply = HookReply::new("ok", vec![1]).stopping_stream();
    assert_eq!((reply.message_type.as_str(), reply.bytes.as_slice()), ("ok", &[1][..]));
    assert_eq!(reply.stream, StreamCommand::Stop);
    assert!(reply.delay.is_none() && reply.upgrade.is_none());

    assert_eq!(DeviceStream::new("ticks", Ticks(1)).name(), "ticks");
    assert_eq!(ConnectionUpgrade::new("echo", Echo).name(), "echo");
    assert_eq!(Ticks(1).next_item().map(|item| item.bytes), Some(vec![b'T', 0]));
    assert_eq!(Echo.on_bytes(&mut vec![7]), UpgradeReply::send(vec![7]));
    let refusal = Rejection::silent("no");
    assert_eq!((refusal.reason.as_str(), refusal.reply), ("no", None));
    let last = UpgradeReply::close(vec![1]);
    assert!(last.close && last.bytes == [1]);
    assert_eq!(HookReply::new("ok", vec![1]).stream, StreamCommand::Keep);
    let started = HookReply::new("ok", vec![1]).with_stream(DeviceStream::new("ticks", Ticks(1)));
    assert!(matches!(started.stream, StreamCommand::Start(stream) if stream.name() == "ticks"));

    // How a program that embeds the simulator installs them.
    let _: fn(Simulator, Arc<dyn Hooks>) -> Simulator = Simulator::with_hooks;
    let _: fn(Fleet, Arc<dyn Hooks>) -> Fleet = Fleet::with_hooks;
}
