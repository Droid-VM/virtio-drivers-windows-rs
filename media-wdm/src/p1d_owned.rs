//! OWNED-CAPTURE (2026-11-27): the client's own memory as the decoder's picture
//! buffers.
//!
//! Until now every decoded picture took this road: the host decoded into a
//! buffer of the `media_host` pool, this driver mapped that buffer into the
//! client, the client copied the picture into a staging texture, and the GPU
//! copied that into the texture the application reads.  Here the first copy
//! goes away, and on a host that decodes straight into guest memory (crosvm's
//! msm_vidc back end) so does the host's own: the client hands over the memory
//! of its staging textures, this driver locks those pages and queues them as
//! `V4L2_MEMORY_USERPTR` buffers -- a scatter list of guest-physical runs with
//! every QBUF, the virtio-media way -- and the picture is in GPU-visible memory
//! the moment it is decoded.
//!
//! The order is the stateful decoder's own (`dev-decoder.rst`, "Initialization"):
//! the bitstream queue first, an access unit, `SOURCE_CHANGE`, and only then the
//! picture queue, in the layout the decoder announced.  [`set_decode_order`]
//! also asks for a picture per access unit (the display-delay controls), which
//! on a host with `backend=auto` is what selects the direct back end; a host
//! that has no such control answers `EINVAL` and decodes as before, into the
//! client's buffers all the same.
//!
//! Lifetime: the pages stay locked from ATTACH until the host session is gone
//! (CLOSE, FLUSH, the handle's cleanup) -- [`OwnedTable`]'s `Drop` unlocks them,
//! and every path that forgets a session drops its table only after the host
//! answered the CLOSE.

use super::*;

pub(crate) const V4L2_MEMORY_USERPTR: u32 = 2;
const V4L2_IOCTL_G_CTRL: u32 = 27;
const CID_MIN_BUFFERS_FOR_CAPTURE: u32 = 0x0098_0927;
const CID_DISPLAY_DELAY_ENABLE: u32 = 0x0099_0B8E;
const PAGE: u64 = 4096;
/// `struct virtio_media_sg_entry { u64 start; u32 len; u32 padding; }`
const SG_ENTRY: usize = 16;

/// One session's attached buffers.  Lives in a `Vec` of at most one element on
/// the [`SessionSlot`] (a fallible box); `SessionConfig::own` points at it while
/// it exists, so the code that only has the `cfg` can still requeue a buffer.
pub(crate) struct OwnedTable {
    pub(crate) count: u32,
    /// `plane.length` of every QBUF: the decoder's `sizeimage` at ATTACH time.
    pub(crate) sizeimage: u32,
    /// The process whose addresses these are (evidence for the log only: the
    /// lock is on the pages, not on the address space).
    pub(crate) process: usize,
    mdl: [*mut wdm::MDL; MAX_CAPTURE_BUFS],
    pub(crate) va: [u64; MAX_CAPTURE_BUFS],
    pub(crate) len: [u32; MAX_CAPTURE_BUFS],
    sg_first: [u32; MAX_CAPTURE_BUFS],
    sg_count: [u32; MAX_CAPTURE_BUFS],
    /// Every buffer's runs, back to back: (guest-physical start, bytes).
    sg: Vec<(u64, u32)>,
    /// The QBUF request is assembled here, then written to the DMA block once.
    scratch: Vec<u8>,
    /// How consecutive pages of the buffers follow each other physically: the
    /// next page frame, the previous one, or neither (evidence for why a buffer
    /// is so many runs).
    big_va: *mut u8,
    big_pa: u64,
    big_len: usize,
    pub(crate) requeues: u64,
}

impl OwnedTable {
    fn empty(big: &virtio_media::Buf) -> Self {
        Self {
            count: 0,
            sizeimage: 0,
            process: 0,
            mdl: [ptr::null_mut(); MAX_CAPTURE_BUFS],
            va: [0; MAX_CAPTURE_BUFS],
            len: [0; MAX_CAPTURE_BUFS],
            sg_first: [0; MAX_CAPTURE_BUFS],
            sg_count: [0; MAX_CAPTURE_BUFS],
            sg: Vec::new(),
            scratch: Vec::new(),
            big_va: big.va,
            big_pa: big.pa,
            big_len: big.len,
            requeues: 0,
        }
    }

    pub(crate) fn runs(&self) -> u32 {
        self.sg.len() as u32
    }

    pub(crate) fn max_runs(&self) -> u32 {
        let mut most = 0;
        for i in 0..self.count as usize {
            most = most.max(self.sg_count[i]);
        }
        most
    }
}

impl Drop for OwnedTable {
    fn drop(&mut self) {
        for mdl in self.mdl.iter_mut() {
            if !mdl.is_null() {
                // SAFETY: locked by `lock_pages` and unlocked exactly once, here.
                unsafe {
                    wdm::MmUnlockPages(*mdl);
                    wdm::IoFreeMdl(*mdl);
                }
                *mdl = ptr::null_mut();
            }
        }
    }
}

/// Forget a session's attached buffers: unlock the pages and clear the `cfg`'s
/// view of them.  Only after the host session is gone, or after the picture
/// queue was stopped and freed (`REQBUFS(0)`): until then the host may write.
pub(crate) fn release(owned: &mut Vec<OwnedTable>, cfg: &mut SessionConfig) {
    cfg.own = ptr::null_mut();
    cfg.owned_ready = false;
    cfg.owned_out = 0;
    cfg.owned_next = 0;
    owned.clear();
}

/// Lock `len` bytes at the user address `va` for writing and describe them.
unsafe fn lock_pages(va: u64, len: u32) -> Result<*mut wdm::MDL, virtio_media::Error> {
    let mdl = wdm::IoAllocateMdl(va as usize as *mut c_void, len, 0, 0, ptr::null_mut());
    if mdl.is_null() {
        return Err(virtio_media::Error::Errno(12));
    }
    // MmProbeAndLockPages raises instead of returning a status.
    let locked = microseh::try_seh(|| unsafe {
        wdm::MmProbeAndLockPages(
            mdl,
            wdm::MODE::UserMode.0 as wdm::KPROCESSOR_MODE,
            wdm::LOCK_OPERATION::IoWriteAccess,
        )
    });
    if locked.is_err() {
        wdm::IoFreeMdl(mdl);
        return Err(virtio_media::Error::Errno(14));
    }
    Ok(mdl)
}

/// Ask the host for pictures in decode order, one per access unit (the kernel's
/// `V4L2_CID_MPEG_VIDEO_DEC_DISPLAY_DELAY_ENABLE`, delay 0).  Must come after
/// `S_FMT(OUTPUT)` -- the host judges it by the coded format -- and before the
/// bitstream queue starts.  `false`: the host has no such control (it decodes
/// with MediaCodec only), which is not an error.
pub(crate) unsafe fn set_decode_order(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    req_base: &virtio_media::Buf,
    resp: &virtio_media::Buf,
    session_id: u32,
    enable: bool,
    log: &mut dyn virtio_media::Log,
) -> bool {
    let mut control = [0u8; 8];
    let mut out = [0u8; 8];
    virtio_media::write_u32(&mut control, 0, CID_DISPLAY_DELAY_ENABLE);
    virtio_media::write_u32(&mut control, 4, enable as u32);
    match do_ioctl(
        mmio, q0, req_base, resp, session_id, virtio_media::V4L2_IOCTL_S_CTRL, &control, &mut out, log,
    ) {
        Ok(_) => {
            vlog(log, format_args!("OWNED: decode order (display delay 0) {}", if enable { "asked for" } else { "withdrawn" }));
            true
        }
        Err(e) => {
            vlog(
                log,
                format_args!(
                    "OWNED: the host has no display-delay control ({}) -- pictures in its own order",
                    e.text()
                ),
            );
            false
        }
    }
}

/// `V4L2_CID_MIN_BUFFERS_FOR_CAPTURE`, or 4 when the host does not say.
unsafe fn min_capture_buffers(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    req_base: &virtio_media::Buf,
    resp: &virtio_media::Buf,
    session_id: u32,
    log: &mut dyn virtio_media::Log,
) -> u32 {
    let mut control = [0u8; 8];
    let mut out = [0u8; 8];
    virtio_media::write_u32(&mut control, 0, CID_MIN_BUFFERS_FOR_CAPTURE);
    match do_ioctl(mmio, q0, req_base, resp, session_id, V4L2_IOCTL_G_CTRL, &control, &mut out, log) {
        Ok(n) if n >= 8 => virtio_media::read_u32(&out, 4).clamp(1, MAX_CAPTURE_BUFS as u32),
        _ => 4,
    }
}

/// Wait for the host's `SOURCE_CHANGE` and answer the layout it announced.
pub(crate) unsafe fn wait_format(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    req_base: &virtio_media::Buf,
    resp: &virtio_media::Buf,
    fan: &mut Fanout,
    cfg: &mut SessionConfig,
    pending: &mut PendingFrames,
    timeout_ms: u32,
    log: &mut dyn virtio_media::Log,
) -> Result<vmedia_abi::VM_FORMAT_OUT, virtio_media::Error> {
    if !cfg.configured || !cfg.owned {
        return Err(virtio_media::Error::DeviceStatus(0));
    }
    let max_spins = timeout_ms.saturating_mul(2).max(1).min(60_000);
    let mut spins = 0u32;
    let t0 = qpc_now();
    while !cfg.src_change {
        match pump_event(mmio, q0, req_base, resp, cfg, fan, log) {
            // Cannot happen before ATTACH (the decoder has no buffer to fill);
            // kept in order all the same rather than dropped.
            Pump::Frame(index, used) => pending.push(index, used),
            Pump::Error(errno) => return Err(virtio_media::Error::Errno(errno)),
            Pump::Handled => {}
            Pump::Idle => {
                spins += 1;
                if spins >= max_spins {
                    return Err(virtio_media::Error::EventTimeout(spins));
                }
                irq::wait(mmio.wdf_device);
            }
        }
    }
    let waited = qpc_ms_since(t0);
    let min = min_capture_buffers(mmio, q0, req_base, resp, fan.own_host, log);
    let out = vmedia_abi::VM_FORMAT_OUT {
        Width: cfg.width,
        Height: cfg.height,
        Stride: cfg.capture_stride,
        SizeImage: cfg.capture_sizeimage,
        FourCC: cfg.capture_fourcc,
        MinBuffers: min,
        DecodeOrder: cfg.decode_order as u32,
        Reserved0: 0,
    };
    let mut line = virtio_media::LineBuf::new();
    let _ = write!(
        line,
        "OWNED format after {:.2} ms: {} {}x{} stride {} sizeimage {}, at least {} buffer(s), {}",
        waited,
        capture_fourcc_name(out.FourCC),
        out.Width,
        out.Height,
        out.Stride,
        out.SizeImage,
        out.MinBuffers,
        if cfg.decode_order { "decode order" } else { "the host's order" }
    );
    vlog(log, format_args!("{}", line.as_str()));
    Ok(out)
}

/// `QBUF(CAPTURE, USERPTR)` of buffer `index`: the buffer, its one plane, and
/// the scatter list of the plane's pages.
unsafe fn qbuf_owned(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    resp: &virtio_media::Buf,
    session_id: u32,
    table: &mut OwnedTable,
    index: usize,
    log: &mut dyn virtio_media::Log,
) -> Result<(), virtio_media::Error> {
    if index >= table.count as usize {
        return Err(virtio_media::Error::EventIndex(index as u32));
    }
    let first = table.sg_first[index] as usize;
    let count = table.sg_count[index] as usize;
    let base = 16;
    let plane = base + virtio_media::V4L2_BUFFER_SIZE;
    let sg_off = plane + virtio_media::V4L2_PLANE_SIZE;
    let total = sg_off + SG_ENTRY * count;
    if total > table.big_len || total > table.scratch.capacity() {
        return Err(virtio_media::Error::QueueMemorySmall(total, table.big_len));
    }
    table.scratch.clear();
    table.scratch.resize(total, 0);
    let req = table.scratch.as_mut_slice();
    virtio_media::write_u32(req, 0, virtio_media::MEDIA_CMD_IOCTL);
    virtio_media::write_u32(req, 8, session_id);
    virtio_media::write_u32(req, 12, virtio_media::V4L2_IOCTL_QBUF);
    build_buffer(
        &mut req[base..base + virtio_media::V4L2_BUFFER_SIZE],
        index as u32,
        virtio_media::V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
        V4L2_MEMORY_USERPTR,
        0,
        0,
        1,
    );
    virtio_media::write_u32(req, plane + virtio_media::V4L2_PLANE_BYTESUSED, 0);
    virtio_media::write_u32(req, plane + virtio_media::V4L2_PLANE_LENGTH, table.sizeimage);
    virtio_media::write_u64(req, plane + virtio_media::V4L2_PLANE_OFFSET, table.va[index]);
    for (n, (start, len)) in table.sg[first..first + count].iter().enumerate() {
        let at = sg_off + n * SG_ENTRY;
        virtio_media::write_u64(req, at, *start);
        virtio_media::write_u32(req, at + 8, *len);
        virtio_media::write_u32(req, at + 12, 0);
    }
    let big = virtio_media::Buf { va: table.big_va, pa: table.big_pa, len: table.big_len };
    let mut out = [0u8; 256];
    submit_req(mmio, q0, &big, resp, &table.scratch[..total], &mut out, COMMAND_SPINS, log)?;
    Ok(())
}

/// Give buffer `index` back to the decoder (the owned form of
/// [`requeue_capture`], which calls this).
pub(crate) unsafe fn requeue(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    resp: &virtio_media::Buf,
    session_id: u32,
    cfg: &mut SessionConfig,
    index: usize,
    log: &mut dyn virtio_media::Log,
) {
    let bit = 1u32 << index.min(31);
    // SAFETY: `cfg.own` is set by `attach` to the table on this session's slot
    // and cleared by `release` before the table goes.
    let Some(table) = cfg.own.as_mut() else { return };
    match qbuf_owned(mmio, q0, resp, session_id, table, index, log) {
        Ok(()) => {
            table.requeues = table.requeues.saturating_add(1);
            cfg.cap_queued |= bit;
            cfg.owned_out &= !bit;
        }
        Err(e) => {
            cfg.cap_queued &= !bit;
            vlog(
                log,
                format_args!(
                    "OWNED capture[{}] re-QBUF failed: {} (the picture queue loses one buffer)",
                    index,
                    e.text()
                ),
            );
        }
    }
}

/// Lock `vas.len()` buffers of `length` bytes each, set the picture queue up
/// with them and start it.  On any failure nothing stays locked or queued.
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn attach(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    req_base: &virtio_media::Buf,
    resp: &virtio_media::Buf,
    big: &virtio_media::Buf,
    session_id: u32,
    cfg: &mut SessionConfig,
    owned: &mut Vec<OwnedTable>,
    vas: &[u64],
    length: u32,
    log: &mut dyn virtio_media::Log,
) -> Result<vmedia_abi::VM_ATTACH_OUT, virtio_media::Error> {
    let count = vas.len();
    if !cfg.configured || !cfg.owned || cfg.owned_ready || !cfg.src_change || !owned.is_empty() {
        vlog(
            log,
            format_args!(
                "OWNED attach refused: configured={} owned={} attached={} format-known={}",
                cfg.configured, cfg.owned, cfg.owned_ready, cfg.src_change
            ),
        );
        return Err(virtio_media::Error::DeviceStatus(0));
    }
    let sizeimage = cfg.capture_sizeimage;
    let need = (sizeimage as u64 + PAGE - 1) & !(PAGE - 1);
    if count == 0
        || count > MAX_CAPTURE_BUFS
        || sizeimage == 0
        || (length as u64) < need
        || (length as u64) & (PAGE - 1) != 0
    {
        vlog(
            log,
            format_args!(
                "OWNED attach refused: {} buffer(s) of {} bytes for a picture of {} bytes",
                count, length, sizeimage
            ),
        );
        return Err(virtio_media::Error::Errno(22));
    }
    for (i, va) in vas.iter().enumerate() {
        if *va == 0 || *va & (PAGE - 1) != 0 || vas[..i].contains(va) {
            vlog(log, format_args!("OWNED attach refused: buffer {} at 0x{:X} (unaligned, null or twice)", i, va));
            return Err(virtio_media::Error::Errno(22));
        }
    }
    if owned.try_reserve_exact(1).is_err() {
        return Err(virtio_media::Error::Errno(12));
    }
    let t0 = qpc_now();
    let mut table = OwnedTable::empty(big);
    table.sizeimage = sizeimage;
    table.process = wdm::IoGetCurrentProcess() as usize;
    let need_pages = (need / PAGE) as usize;
    // Lock, and turn each buffer's pages into runs.  Only the pages the decoder
    // writes go into the list: the device reads entries until they cover
    // `sizeimage`, and its dma-buf wants whole pages.
    for (i, va) in vas.iter().enumerate() {
        let mdl = lock_pages(*va, length)?; // a failure drops `table`, which unlocks the rest
        table.mdl[i] = mdl;
        table.va[i] = *va;
        table.len[i] = length;
        table.count = i as u32 + 1;
        let pages = wdm::MdlRef(mdl).physical_pages();
        if pages.len() < need_pages {
            return Err(virtio_media::Error::Errno(14));
        }
        let first = table.sg.len();
        let mut run_start = pages[0];
        let mut run_pages = 1u64;
        for pfn in pages[1..need_pages].iter() {
            if *pfn == run_start + run_pages && run_pages < 0x8_0000 {
                run_pages += 1;
                continue;
            }
            if table.sg.try_reserve(1).is_err() {
                return Err(virtio_media::Error::Errno(12));
            }
            table.sg.push((run_start * PAGE, (run_pages * PAGE) as u32));
            run_start = *pfn;
            run_pages = 1;
        }
        if table.sg.try_reserve(1).is_err() {
            return Err(virtio_media::Error::Errno(12));
        }
        table.sg.push((run_start * PAGE, (run_pages * PAGE) as u32));
        table.sg_first[i] = first as u32;
        table.sg_count[i] = (table.sg.len() - first) as u32;
    }
    let most = table.max_runs() as usize;
    let biggest = 16 + virtio_media::V4L2_BUFFER_SIZE + virtio_media::V4L2_PLANE_SIZE + SG_ENTRY * most;
    if biggest > big.len || table.scratch.try_reserve_exact(biggest).is_err() {
        vlog(
            log,
            format_args!(
                "OWNED attach refused: a buffer is {} run(s), its QBUF {} bytes, the request area {}",
                most, biggest, big.len
            ),
        );
        return Err(virtio_media::Error::QueueMemorySmall(biggest, big.len));
    }
    let t_locked = qpc_now();

    let mut rb = [0u8; virtio_media::V4L2_REQBUFS_SIZE];
    let mut out = [0u8; 256];
    virtio_media::write_u32(&mut rb, 0, count as u32);
    virtio_media::write_u32(&mut rb, 4, virtio_media::V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE);
    virtio_media::write_u32(&mut rb, 8, V4L2_MEMORY_USERPTR);
    let granted = match do_ioctl(
        mmio, q0, req_base, resp, session_id, virtio_media::V4L2_IOCTL_REQBUFS, &rb, &mut out, log,
    ) {
        Ok(_) => virtio_media::read_u32(&out, 0),
        Err(e) => {
            vlog(log, format_args!("OWNED REQBUFS CAPTURE (USERPTR, {}) refused: {}", count, e.text()));
            return Err(e);
        }
    };
    let undo = |mmio: &mut Kmmio, q0: &mut virtio_media::Queue, log: &mut dyn virtio_media::Log| {
        streamoff(mmio, q0, req_base, resp, session_id, virtio_media::V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, "CAPTURE", log);
        free_queue_of(mmio, q0, req_base, resp, session_id, virtio_media::V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_MEMORY_USERPTR, "CAPTURE", log);
    };
    if granted as usize != count {
        vlog(log, format_args!("OWNED REQBUFS CAPTURE: asked {} granted {} -> giving the queue back", count, granted));
        undo(mmio, q0, log);
        return Err(virtio_media::Error::Errno(12));
    }
    // Only what the decoder needs to begin is queued here (the host's msm_vidc
    // back end starts its own queue at four buffers, and the hardware decodes
    // with fewer than its minimum as long as more keep coming: measured with
    // tools/vidcprobe).  Queueing a buffer is the slow part of this call when
    // the client's memory is fragmented -- the host maps every page run for the
    // hardware, 3-6 ms for a 1080p buffer of 765 runs -- and the first picture
    // waits for this call.  The rest follow two per access unit (`top_up`).
    let early = core::cmp::min(count, 4);
    for i in 0..early {
        if let Err(e) = qbuf_owned(mmio, q0, resp, session_id, &mut table, i, log) {
            vlog(
                log,
                format_args!(
                    "OWNED QBUF CAPTURE[{}] ({} run(s), {} bytes at 0x{:X}) refused: {}",
                    i, table.sg_count[i], length, table.va[i], e.text()
                ),
            );
            undo(mmio, q0, log);
            return Err(e);
        }
    }
    if let Err(e) = streamon(
        mmio, q0, req_base, resp, session_id, virtio_media::V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, "CAPTURE", log,
    ) {
        undo(mmio, q0, log);
        return Err(e);
    }
    let t_done = qpc_now();
    // Where the call's time went (VM_ATTACH_OUT.Timing).
    let tenths = |from: u64, to: u64| (qpc_ms_between(from, to) * 10.0).min(65535.0) as u32;
    let result = vmedia_abi::VM_ATTACH_OUT {
        Count: count as u32,
        Runs: table.runs(),
        MaxRuns: table.max_runs(),
        Timing: tenths(t0, t_locked) | tenths(t_locked, t_done) << 16,
    };
    let mut line = virtio_media::LineBuf::new();
    let _ = write!(
        line,
        "OWNED attach ok: {} buffer(s) of {} bytes (picture {}), {} queued now, {} run(s) in all, {} at most, lock {:.2} ms, queue {:.2} ms",
        count,
        length,
        sizeimage,
        early,
        result.Runs,
        result.MaxRuns,
        qpc_ms_between(t0, t_locked),
        qpc_ms_between(t_locked, t_done)
    );
    vlog(log, format_args!("{}", line.as_str()));
    owned.push(table);
    cfg.own = owned.as_mut_ptr();
    cfg.capture_count = count as u32;
    cfg.cap_queued = mask_bits(early as u32);
    cfg.owned_next = early as u32;
    cfg.owned_out = 0;
    for i in 0..count {
        cfg.cap_len[i] = length;
    }
    cfg.owned_ready = true;
    Ok(result)
}

/// Queue up to `most` of the attached buffers that ATTACH left for later.  Called
/// with every access unit until all are with the decoder.
pub(crate) unsafe fn top_up(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    resp: &virtio_media::Buf,
    session_id: u32,
    cfg: &mut SessionConfig,
    most: u32,
    log: &mut dyn virtio_media::Log,
) {
    // SAFETY: see `requeue`.
    let Some(table) = cfg.own.as_mut() else { return };
    let mut left = most;
    while left > 0 && cfg.owned_next < cfg.capture_count {
        let index = cfg.owned_next as usize;
        match qbuf_owned(mmio, q0, resp, session_id, table, index, log) {
            Ok(()) => {
                cfg.cap_queued |= 1u32 << index;
                cfg.owned_next += 1;
                left -= 1;
            }
            Err(e) => {
                // The decoder goes on with what it has; do not try this one for ever.
                vlog(
                    log,
                    format_args!(
                        "OWNED late QBUF CAPTURE[{}] refused: {} -- {} buffer(s) stay out of the queue",
                        index,
                        e.text(),
                        cfg.capture_count - cfg.owned_next
                    ),
                );
                cfg.owned_next = cfg.capture_count;
                return;
            }
        }
    }
}

/// The owned form of `map_frame`: wait for a picture and say which of the
/// client's buffers it is in.  Nothing is mapped; the buffer stays out of the
/// decoder's queue until [`requeue`].
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn take(
    mmio: &mut Kmmio,
    q0: &mut virtio_media::Queue,
    req_base: &virtio_media::Buf,
    resp: &virtio_media::Buf,
    fan: &mut Fanout,
    cfg: &mut SessionConfig,
    pending: &mut PendingFrames,
    timeout_ms: u32,
    log: &mut dyn virtio_media::Log,
) -> Result<vmedia_abi::VM_FRAME_MAP, virtio_media::Error> {
    if !cfg.owned_ready || cfg.own.is_null() {
        return Err(virtio_media::Error::DeviceStatus(0));
    }
    let (index, used) = poll_frame(mmio, q0, req_base, resp, fan, cfg, pending, timeout_ms, log)?;
    let i = index as usize;
    // SAFETY: see `requeue`.
    let (va, len) = match cfg.own.as_ref() {
        Some(table) if i < table.count as usize => (table.va[i], table.len[i]),
        _ => return Err(virtio_media::Error::EventIndex(index)),
    };
    if used == 0 {
        // The decoder returned the buffer without a picture (an error frame).
        requeue(mmio, q0, resp, fan.own_host, cfg, i, log);
        return Err(virtio_media::Error::ShortFrame(0, cfg.capture_sizeimage as usize));
    }
    cfg.owned_out |= 1u32 << index;
    Ok(vmedia_abi::VM_FRAME_MAP {
        Width: cfg.width,
        Height: cfg.height,
        Stride: cfg.capture_stride,
        Size: (cfg.capture_stride as u64 * cfg.height as u64 * 3 / 2).min(u32::MAX as u64) as u32,
        BytesUsed: used,
        FourCC: cfg.capture_fourcc,
        SessionId: fan.own_host,
        Index: index,
        UserVa: va,
        MappedLength: len,
        Flags: vmedia_abi::VM_FRAME_MAP_FLAG_OWNED,
    })
}
