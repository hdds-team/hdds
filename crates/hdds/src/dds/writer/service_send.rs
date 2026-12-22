// SPDX-License-Identifier: Apache-2.0 OR MIT
// Copyright (c) 2025-2026 naskel.com

//! The wire-family mask of a ROS 2 service endpoint.
//!
//! A service endpoint is one its creator marks (`service_endpoint()`), never
//! one recognised by its topic name. The families of its matched remote
//! endpoints (`service_frame`) give the mask a request is framed for. The mask
//! is computed from the matched set when it is asked for, never counted.

use crate::dds::service_frame::{FAMILY_IB16, FAMILY_OOB};

/// Mask bit of the OOB family.
pub(crate) const MASK_OOB: u8 = 1;
/// Mask bit of the IB16 family.
pub(crate) const MASK_IB16: u8 = 2;

/// The mask bit of a wire family; 0 for a family that has none.
pub(crate) fn family_bit(family: u8) -> u8 {
    match family {
        FAMILY_OOB => MASK_OOB,
        FAMILY_IB16 => MASK_IB16,
        _ => 0,
    }
}
