//! Cancellable terminal I/O without blocking tasks or changes to the shell's flags.
use super::{
    core_pairing, parse_args, CliCommand, CliInvocation, CliOutput, LocalSetting, PromptOutput,
};
use rustix::fs::OFlags;
use std::{
    fs::{File, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    os::unix::fs::OpenOptionsExt,
    pin::Pin,
    task::{ready, Context, Poll},
};
use tokio::io::{unix::AsyncFd, AsyncRead, BufReader, ReadBuf};

struct Terminal(AsyncFd<File>);

impl Terminal {
    fn open(path: &str, options: &mut OpenOptions) -> Option<Self> {
        // dup would share O_NONBLOCK with the parent shell.
        let file = options
            .custom_flags((OFlags::NONBLOCK | OFlags::NOCTTY).bits() as i32)
            .open(path)
            .ok()?;
        // SAFETY: AsyncFd owns this nonblocking File. Terminal never replaces or closes its fd.
        let fd = unsafe { AsyncFd::register(file) }.ok()?;
        Some(Self(fd))
    }
}

impl PromptOutput for Terminal {
    async fn show(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        while !bytes.is_empty() {
            let mut guard = self.0.writable().await?;
            if let Ok(result) = guard.try_io(|fd| fd.get_ref().write(bytes)) {
                match result? {
                    0 => return Err(io::ErrorKind::WriteZero.into()),
                    n => bytes = &bytes[n..],
                }
            }
        }
        Ok(())
    }
}

impl AsyncRead for Terminal {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            let mut guard = ready!(self.0.poll_read_ready(cx))?;
            if let Ok(result) = guard.try_io(|fd| fd.get_ref().read(buf.initialize_unfilled())) {
                buf.advance(result?);
                return Poll::Ready(Ok(()));
            }
        }
    }
}

pub(super) fn try_add(args: &[String], sink: &mut io::Stderr) -> Option<CliOutput> {
    if !io::stdin().is_terminal() || !sink.is_terminal() {
        return None;
    }
    let CliInvocation {
        data_dir,
        command:
            CliCommand::LocalSetting(LocalSetting::PeerSave {
                key: None,
                force: false,
                ..
            }),
    } = parse_args(args.iter().cloned()).ok()?
    else {
        return None;
    };
    if !getter_rpc::local_ipc::endpoint_path(&data_dir).exists()
        || !getter_rpc::instance_lock::is_held(&data_dir).ok()?
    {
        return None;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    let (mut input, mut output) = {
        let _entered = runtime.enter();
        let input = Terminal::open("/proc/self/fd/0", OpenOptions::new().read(true))?;
        let output = Terminal::open("/proc/self/fd/2", OpenOptions::new().write(true))?;
        (BufReader::new(input), output)
    };
    core_pairing::try_add(args, &mut output, &mut input, &runtime)
}
