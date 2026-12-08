// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the byte reader the acrn fuzz targets turn libFuzzer's input into
//! structured values with. Once the input runs out it reads zeros, so
//! every input, however short, gives a complete value.

/// The most choices one input byte can pick from evenly enough.
const CHOICES_PER_BYTE: usize = 256;

/// Reads values off the front of a fuzz input.
pub struct Input<'a> {
    unread: &'a [u8],
}

impl<'a> Input<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Input { unread: data }
    }

    /// Whether the input is used up.
    pub fn is_empty(&self) -> bool {
        self.unread.is_empty()
    }

    /// The bytes not read yet.
    pub fn rest(&self) -> &'a [u8] {
        self.unread
    }

    /// The next `N` bytes, zero-padded past the end.
    pub fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0u8; N];
        let head = self.slice(N);
        out[..head.len()].copy_from_slice(head);
        out
    }

    /// The next `len` bytes (fewer at the end of the input).
    pub fn slice(&mut self, len: usize) -> &'a [u8] {
        let available = self.unread.len().min(len);
        let (head, tail) = self.unread.split_at(available);
        self.unread = tail;
        head
    }

    pub fn u8(&mut self) -> u8 {
        let [byte] = self.bytes::<1>();
        byte
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_le_bytes(self.bytes())
    }

    pub fn u32(&mut self) -> u32 {
        u32::from_le_bytes(self.bytes())
    }

    pub fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes())
    }

    /// The low bit of the next byte.
    pub fn bool(&mut self) -> bool {
        self.u8() & 1 != 0
    }

    /// True once in `n` times (by the next byte): for the rare case.
    pub fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    /// A value in [0, n); 0 when `n` is 0. One byte is read for up to 256
    /// choices, four bytes for more.
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        if n <= CHOICES_PER_BYTE {
            self.u8() as usize % n
        } else {
            self.u32() as usize % n
        }
    }

    /// One of `choices`, picked by the next byte. A choice listed twice is
    /// picked twice as often: a table with repeats is a weighted table.
    pub fn pick<T: Copy>(&mut self, choices: &[T]) -> T {
        choices[self.below(choices.len())]
    }

    /// One of `choices`, given as (weight, choice): each is picked as often
    /// as its weight says, out of the sum of the weights.
    pub fn pick_weighted<T: Copy>(&mut self, choices: &[(usize, T)]) -> T {
        let total: usize = choices.iter().map(|&(weight, _)| weight).sum();
        let mut ticket = self.below(total);
        for &(weight, choice) in choices {
            if ticket < weight {
                return choice;
            }
            ticket -= weight;
        }
        panic!("pick_weighted needs a choice of non-zero weight");
    }
}

/// `len` bytes that look like what an earlier user left behind, made from
/// `seed` (xorshift64): the stale contents of a page or a batch array.
pub fn stale_bytes(seed: u64, len: usize) -> Vec<u8> {
    // xorshift64 never leaves zero, so start from an odd state.
    let mut state = seed | 1;
    let mut next_byte = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    };
    (0..len).map(|_| next_byte()).collect()
}
