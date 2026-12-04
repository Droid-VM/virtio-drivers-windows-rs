use crate::vmedia_abi::{VM_ENCODER_CONFIG, VM_ENCODER_INPUT, VM_ENCODER_GET_PACKET_IN,
    VM_ENCODER_CONTROL, VM_ENCODER_ABI_VERSION, VM_ENCODER_INPUT_FORCE_KEYFRAME,
    VM_ENCODER_PACKET_INFO, VM_ENCODER_CONFIG_CBR, VM_ENCODER_RATE_CONTROL};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncoderRequestError {
    Version,
    Size,
    Reserved,
    Dimensions,
    Stride,
    PlaneOffset,
    PayloadLength,
    Flags,
    SessionToken,
    PacketCapacity,
    Timeout,
    Overflow,
    Bitrate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nv12Layout {
    pub y_end: u32,
    pub uv_end: u32,
    pub total: u32,
}

pub fn encoder_packet_flags(keyframe: bool, last: bool) -> u32 {
    (if keyframe { crate::vmedia_abi::VM_ENCODER_PACKET_FLAG_KEYFRAME } else { 0 })
        | (if last { crate::vmedia_abi::VM_ENCODER_PACKET_FLAG_DRAIN_DONE } else { 0 })
}

pub fn validate_format_reply_len(used: usize, required: usize) -> Result<(), EncoderRequestError> {
    if used < required { return Err(EncoderRequestError::PayloadLength); }
    Ok(())
}

pub fn validate_negotiated_dimensions(c: &VM_ENCODER_CONFIG, width: u32, height: u32)
    -> Result<(), EncoderRequestError> {
    if width != c.Width || height != coded_height(c) { return Err(EncoderRequestError::Dimensions); }
    Ok(())
}

/// Rows of luma before the chroma plane: the frame's `Height`, or more when the client pads the
/// luma plane (`UVOffset` a larger multiple of `YStride`) so the frame matches a hardware
/// encoder's own layout and the host can hand it over without a copy. The device is asked for a
/// frame of this height, with the visible `Height` rows as its crop.
pub fn coded_height(c: &VM_ENCODER_CONFIG) -> u32 {
    if c.YStride == 0 { c.Height } else { (c.UVOffset / c.YStride).max(c.Height) }
}

/// Padding rows a client may ask for: up to the next multiple of 64 (hardware encoders align
/// luma heights to 16 or 32).
const MAX_PAD_ROWS: u32 = 64;

pub fn validate_config(c: &VM_ENCODER_CONFIG) -> Result<Nv12Layout, EncoderRequestError> {
    if c.Version != VM_ENCODER_ABI_VERSION { return Err(EncoderRequestError::Version); }
    if c.Size as usize != core::mem::size_of::<VM_ENCODER_CONFIG>() { return Err(EncoderRequestError::Size); }
    let count = ltr_count(c.Flags);
    let mode = c.Flags & !(3 << crate::vmedia_abi::VM_ENCODER_CONFIG_LTR_SHIFT);
    if count > 2 || (mode != VM_ENCODER_CONFIG_CBR && mode != 0 && fixed_qp(mode).is_none()) {
        return Err(EncoderRequestError::Flags);
    }
    let [colorspace, quantization, transfer, reserved] = c.Colorimetry.to_le_bytes();
    if !matches!(colorspace, 0 | 1 | 3 | 5 | 6 | 10)
        || quantization > 2
        || !matches!(transfer, 0 | 1 | 5 | 7)
        || reserved != 0
    {
        return Err(EncoderRequestError::Reserved);
    }
    if c.Width == 0 || c.Height == 0 || (c.Width & 1) != 0 || (c.Height & 1) != 0 {
        return Err(EncoderRequestError::Dimensions);
    }
    if c.YStride < c.Width || c.UVStride < c.Width { return Err(EncoderRequestError::Stride); }
    if c.FrameRateNum == 0 || c.FrameRateDen == 0 || c.Bitrate == 0 || c.GopFrames == 0 {
        return Err(EncoderRequestError::Dimensions);
    }
    let y=(c.YStride as u64).checked_mul(c.Height as u64).ok_or(EncoderRequestError::Overflow)?;
    let uvrows=(c.Height/2) as u64;
    let uv=uvrows.checked_mul(c.UVStride as u64).ok_or(EncoderRequestError::Overflow)?;
    let end=y.checked_add(uv).ok_or(EncoderRequestError::Overflow)?;
    if y > u32::MAX as u64 || end > u32::MAX as u64 { return Err(EncoderRequestError::Overflow); }
    // Chroma right after the visible rows, or after padded ones: a whole number of even rows,
    // at most MAX_PAD_ROWS of them.
    let rows = c.UVOffset / c.YStride;
    if c.UVOffset % c.YStride != 0 || (c.UVOffset as u64) < y || rows & 1 != 0 || rows - c.Height > MAX_PAD_ROWS {
        return Err(EncoderRequestError::PlaneOffset);
    }
    let end = (c.UVOffset as u64).checked_add(uv).ok_or(EncoderRequestError::Overflow)?;
    if end > u32::MAX as u64 { return Err(EncoderRequestError::Overflow); }
    Ok(Nv12Layout { y_end:c.UVOffset, uv_end:end as u32, total:end as u32 })
}

pub fn ltr_count(flags: u32) -> u32 {
    (flags >> crate::vmedia_abi::VM_ENCODER_CONFIG_LTR_SHIFT) & 3
}

pub fn fixed_qp(flags: u32) -> Option<u32> {
    let flags = flags & !(3 << crate::vmedia_abi::VM_ENCODER_CONFIG_LTR_SHIFT);
    let shift = crate::vmedia_abi::VM_ENCODER_CONFIG_QP_SHIFT;
    let encoded = flags >> shift;
    if flags == encoded << shift && (1..=52).contains(&encoded) {
        Some(encoded - 1)
    } else {
        None
    }
}

pub fn validate_get_packet(req:&VM_ENCODER_GET_PACKET_IN,token:u32,out_len:usize)
    ->Result<usize,EncoderRequestError>{
    if req.Version!=VM_ENCODER_ABI_VERSION{return Err(EncoderRequestError::Version)}
    if req.Size as usize!=core::mem::size_of::<VM_ENCODER_GET_PACKET_IN>(){return Err(EncoderRequestError::Size)}
    if req.SessionToken==0||req.SessionToken!=token{return Err(EncoderRequestError::SessionToken)}
    if req.Flags!=0{return Err(EncoderRequestError::Reserved)}
    if req.TimeoutMs>30_000{return Err(EncoderRequestError::Timeout)}
    let header=core::mem::size_of::<VM_ENCODER_PACKET_INFO>();
    let capacity=req.Capacity as usize;
    if capacity==0||capacity.checked_add(header).filter(|&n|n<=out_len).is_none(){
        return Err(EncoderRequestError::PacketCapacity)
    }
    Ok(capacity)
}

pub fn validate_rate_control(req: &VM_ENCODER_RATE_CONTROL, token: u32)
    -> Result<(), EncoderRequestError> {
    if req.Version != VM_ENCODER_ABI_VERSION { return Err(EncoderRequestError::Version); }
    if req.Size as usize != core::mem::size_of::<VM_ENCODER_RATE_CONTROL>() {
        return Err(EncoderRequestError::Size);
    }
    if req.SessionToken == 0 || req.SessionToken != token {
        return Err(EncoderRequestError::SessionToken);
    }
    if req.Bitrate == 0 || req.Bitrate > i32::MAX as u32 {
        return Err(EncoderRequestError::Bitrate);
    }
    Ok(())
}

pub fn validate_control(req:&VM_ENCODER_CONTROL,token:u32)->Result<(),EncoderRequestError>{
    if req.Version!=VM_ENCODER_ABI_VERSION{return Err(EncoderRequestError::Version)}
    if req.Size as usize!=core::mem::size_of::<VM_ENCODER_CONTROL>(){return Err(EncoderRequestError::Size)}
    if req.SessionToken==0||req.SessionToken!=token{return Err(EncoderRequestError::SessionToken)}
    if req.Flags!=0{return Err(EncoderRequestError::Reserved)}
    Ok(())
}

pub fn validate_input(c: &VM_ENCODER_CONFIG, f: &VM_ENCODER_INPUT, payload_len: usize)
    -> Result<Nv12Layout, EncoderRequestError> {
    if f.Version != VM_ENCODER_ABI_VERSION { return Err(EncoderRequestError::Version); }
    if f.Size as usize != core::mem::size_of::<VM_ENCODER_INPUT>() { return Err(EncoderRequestError::Size); }
    if f.Reserved0 != 0 || f.Reserved1 != 0 { return Err(EncoderRequestError::Reserved); }
    let mark = f.Flags >> crate::vmedia_abi::VM_ENCODER_INPUT_LTR_SHIFT;
    if mark > ltr_count(c.Flags) || f.Flags & !(VM_ENCODER_INPUT_FORCE_KEYFRAME | crate::vmedia_abi::VM_ENCODER_INPUT_IN_PLACE | (3 << crate::vmedia_abi::VM_ENCODER_INPUT_LTR_SHIFT)) != 0 { return Err(EncoderRequestError::Flags); }
    if f.SessionToken == 0 || f.SessionToken != c.SessionToken { return Err(EncoderRequestError::SessionToken); }
    if f.YOffset != 0 || f.YStride != c.YStride || f.UVStride != c.UVStride || f.UVOffset != c.UVOffset {
        return Err(EncoderRequestError::PlaneOffset);
    }
    let layout=validate_config(c)?;
    if payload_len < f.DataSize as usize || (f.DataSize as u64) < layout.total as u64 {
        return Err(EncoderRequestError::PayloadLength);
    }
    let yend=(f.YOffset as u64).checked_add(layout.y_end as u64).ok_or(EncoderRequestError::Overflow)?;
    let uvend=(f.UVOffset as u64).checked_add((layout.uv_end-layout.y_end) as u64).ok_or(EncoderRequestError::Overflow)?;
    if yend > f.DataSize as u64 || uvend > f.DataSize as u64 { return Err(EncoderRequestError::PayloadLength); }
    Ok(layout)
}
