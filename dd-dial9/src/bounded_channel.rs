// Copyright 2025-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

//! A byte-bounded channel for bytes payloads.
//!
//! [`tokio::sync::mpsc`] bounds the *number* of queued messages, not their total size. This module
//! wraps a tokio unbounded channel with a shared [`AtomicUsize`] counting the total bytes of the
//! messages currently queued: the sender's [`Sender::try_send`] reserves the message's size against
//! the budget before handing it to the channel, so sends stay synchronous and non-blocking while
//! the total queued bytes never exceeds the budget.
//!
//! The budget covers exactly the messages queued and not yet dequeued. Once dequeued,
//! a payload is owned by the receiver and its memory is the receiver's concern (here the
//! uploader thread processes one segment at a time).
//!
//! Reservation can never over-commit the budget. A reservation is rolled back if the
//! underlying send fails.
//!
//! One caveat: messages still queued when the receiver is dropped never release their reservation.
//! But any every later send fails `Disconnected` anyway.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::{SendError, TryRecvError};

/// A message whose queued memory this channel can measure. Implemented for `Vec<u8>` (the payload
/// type this module exists for) and, in `crate::sink`, for the queued-segment envelope that wraps
/// one. The channel is built on the assumption that [ByteLen::byte_len] is cheap like [Vec::len].
///
/// A type `T` that implements [ByteLen] must guarantee that other threads _cannot_ impact the byte
/// length of an owned copy of `T`, for example through atomics. That is, if I own `t: T`,
/// `t.byte_len()` must always return the same value as long as I don't mutate `t` myself. This is
/// need to guarantee that the byte lengths measured when enqueuing and dequeuing a message agree.
/// For example, `T = Arc<AtomicPtr<Vec<u8>>>` with the obvious implementation for [ByteLen] would
/// violate this condition.
pub(crate) trait ByteLen {
    /// The number of bytes this message contributes to the channel's budget.
    fn byte_len(&self) -> usize;
}

impl ByteLen for Vec<u8> {
    fn byte_len(&self) -> usize {
        self.len()
    }
}

/// Why a send was refused.
pub(crate) enum SendErrorReason {
    /// The message would take the queued bytes over the budget.
    Full,
    /// The message alone is larger than the whole budget, so it can never be queued.
    TooLarge,
    /// The receiver end of the channel was disconnected (the uploader thread is gone).
    Disconnected,
}

/// A refused send, with the message handed back. The `Debug` impl does not print the refused
/// message (its type need not be `Debug`).
pub(crate) struct TrySendError<T> {
    /// Why the send was refused.
    pub(crate) reason: SendErrorReason,
    /// The refused message, returned to the caller, who owns the decision of what to do with it.
    #[allow(dead_code)] // read by tests and useful to callers; sink.rs currently discards it
    pub(crate) message: T,
}

impl<T> std::fmt::Debug for TrySendError<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.reason {
            SendErrorReason::Full => "Full",
            SendErrorReason::TooLarge => "TooLarge",
            SendErrorReason::Disconnected => "Disconnected",
        })
    }
}

/// The shared byte budget of one channel.
#[derive(Debug)]
struct Budget {
    /// The maximum total bytes of queued messages, set once at channel construction.
    limit: usize,
    /// Bytes currently reserved by messages queued and not yet dequeued.
    in_flight: AtomicUsize,
}

/// The producing end of a byte-budgeted channel. Cloning shares the underlying tokio sender and
/// the budget.
pub(crate) struct Sender<T> {
    tx: mpsc::UnboundedSender<T>,
    budget: Arc<Budget>,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Sender {
            tx: self.tx.clone(),
            budget: self.budget.clone(),
        }
    }
}

impl<T> fmt::Debug for Sender<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sender")
            .field("tx", &self.tx)
            .field("budget", &self.budget)
            .finish()
    }
}

/// The consuming end of a byte-budgeted channel.
#[derive(Debug)]
pub(crate) struct Receiver<T> {
    rx: mpsc::UnboundedReceiver<T>,
    budget: Arc<Budget>,
}

/// Creates a byte-budgeted channel whose queued messages' total size never exceeds `byte_limit`.
/// Sends never block: refusal is immediate and returns the message.
pub(crate) fn channel<T: ByteLen>(byte_limit: usize) -> (Sender<T>, Receiver<T>) {
    let budget = Arc::new(Budget {
        limit: byte_limit,
        in_flight: AtomicUsize::new(0),
    });
    // Unbounded: the byte budget above is the memory bound, so the channel itself must never be
    // the limiting factor.
    let (tx, rx) = mpsc::unbounded_channel();

    (
        Sender {
            tx,
            budget: Arc::clone(&budget),
        },
        Receiver { rx, budget },
    )
}

impl<T: ByteLen> Sender<T> {
    /// Offers a message without blocking, reserving its size against the shared byte budget first.
    /// On any refusal the message is handed back in the error.
    pub(crate) fn try_send(&self, msg: T) -> Result<(), TrySendError<T>> {
        let len = msg.byte_len();

        if len > self.budget.limit {
            return Err(TrySendError {
                reason: SendErrorReason::TooLarge,
                message: msg,
            });
        }

        // Reserve `len` bytes with a CAS loop, so concurrent senders can never over-commit.
        let mut current = self.budget.in_flight.load(Ordering::Relaxed);

        loop {
            let next = match current.checked_add(len) {
                Some(next) if next <= self.budget.limit => next,
                _ => {
                    // If the receiver has been dropped, we favour `Disconnected` as an error,
                    // letting the caller distinguish between a dropped receiver and backpressure.
                    if self.tx.is_closed() {
                        return Err(TrySendError {
                            reason: SendErrorReason::Disconnected,
                            message: msg,
                        });
                    }

                    return Err(TrySendError {
                        reason: SendErrorReason::Full,
                        message: msg,
                    });
                }
            };

            match self.budget.in_flight.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                // Spurious failure or a racing reservation/dequeue. Let's retry.
                Err(observed) => current = observed,
            }
        }

        // The unbounded channel only refuses on disconnect, which maps to this module's
        // `Disconnected` reason.
        self.tx.send(msg).map_err(|SendError(msg)| {
            self.budget.in_flight.fetch_sub(len, Ordering::Relaxed);
            TrySendError {
                reason: SendErrorReason::Disconnected,
                message: msg,
            }
        })
    }

    /// The bytes currently reserved by queued messages (diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn in_flight_bytes(&self) -> usize {
        self.budget.in_flight.load(Ordering::Relaxed)
    }
}

impl<T: ByteLen> Receiver<T> {
    /// Awaits the next message and releases its bytes back to the budget. Returns `None` once
    /// every sender has been dropped (and the queue drained).
    ///
    /// Cancel-safe: dropping the future never loses a message.
    pub(crate) async fn recv(&mut self) -> Option<T> {
        let msg = self.rx.recv().await?;
        self.budget
            .in_flight
            .fetch_sub(msg.byte_len(), Ordering::Relaxed);
        Some(msg)
    }

    /// Dequeues a message without blocking, and releases its bytes back to the budget. Fails with
    /// [`TryRecvError::Empty`] when nothing is queued and with [`TryRecvError::Disconnected`]
    /// once every sender is gone.
    pub(crate) fn try_recv(&mut self) -> Result<T, TryRecvError> {
        let msg = self.rx.try_recv()?;
        self.budget
            .in_flight
            .fetch_sub(msg.byte_len(), Ordering::Relaxed);
        Ok(msg)
    }

    /// The bytes currently reserved by queued messages (diagnostics and tests).
    #[cfg(test)]
    pub(crate) fn in_flight_bytes(&self) -> usize {
        self.budget.in_flight.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn payload(len: usize) -> Vec<u8> {
        vec![0u8; len]
    }

    /// A message larger than the whole budget is refused outright, with the message handed back.
    #[test]
    fn refuses_a_message_larger_than_the_whole_budget() {
        let (tx, _rx) = channel::<Vec<u8>>(8);
        match tx.try_send(payload(9)) {
            Err(e) => {
                assert!(matches!(e.reason, SendErrorReason::TooLarge));
                assert_eq!(e.message.len(), 9);
            }
            _ => panic!("a message over the whole budget must be refused TooLarge"),
        }
    }

    /// The budget fills exactly, further sends are refused `Full`, a refusal leaks no
    /// reservation, and a dequeue releases bytes for new sends.
    #[test]
    fn fills_to_the_budget_then_refuses_until_a_dequeue() {
        let (tx, mut rx) = channel::<Vec<u8>>(10);
        assert!(tx.try_send(payload(4)).is_ok());
        assert!(tx.try_send(payload(6)).is_ok());
        assert_eq!(tx.in_flight_bytes(), 10);
        assert!(matches!(
            tx.try_send(payload(1)),
            Err(TrySendError {
                reason: SendErrorReason::Full,
                ..
            })
        ));
        // The refused message left no phantom reservation behind.
        assert_eq!(tx.in_flight_bytes(), 10);
        assert!(matches!(
            tx.try_send(payload(1)),
            Err(TrySendError {
                reason: SendErrorReason::Full,
                ..
            })
        ));

        let dequeued = rx.try_recv().unwrap();
        assert_eq!(dequeued.len(), 4);
        assert_eq!(rx.in_flight_bytes(), 6);
        assert!(tx.try_send(payload(1)).is_ok());
        assert_eq!(tx.in_flight_bytes(), 7);
    }

    /// Sender clones share one budget: their combined accepted payloads never exceed it.
    #[test]
    fn sender_clones_share_the_budget() {
        let (tx, _rx) = channel::<Vec<u8>>(8);
        let tx2 = tx.clone();
        assert!(tx.try_send(payload(5)).is_ok());
        assert!(matches!(
            tx2.try_send(payload(4)),
            Err(TrySendError {
                reason: SendErrorReason::Full,
                ..
            })
        ));
        assert!(tx2.try_send(payload(3)).is_ok());
        assert_eq!(tx.in_flight_bytes(), 8);
    }

    /// A dropped receiver disconnects the sender, which returns the message and does not leak
    /// the reservation it had optimistically taken.
    #[test]
    fn a_dropped_receiver_disconnects_without_leaking_the_reservation() {
        let (tx, rx) = channel::<Vec<u8>>(8);
        drop(rx);
        match tx.try_send(payload(4)) {
            Err(e) => {
                assert!(matches!(e.reason, SendErrorReason::Disconnected));
                assert_eq!(e.message.len(), 4);
            }
            _ => panic!("must report Disconnected"),
        }
        assert_eq!(tx.in_flight_bytes(), 0);
        assert!(matches!(
            tx.try_send(payload(4)),
            Err(TrySendError {
                reason: SendErrorReason::Disconnected,
                ..
            })
        ));
    }

    /// The core invariant under concurrency: many senders racing the CAS reservation can never
    /// over-commit the budget. Here they push until refused while nobody dequeues, so the
    /// accepted payloads must sum to the budget's largest multiple of the payload size —
    /// exactly the budget when it divides, and never a byte over it when it does not.
    #[test]
    fn concurrent_senders_never_over_commit_the_budget() {
        const LIMIT: usize = 10_000;
        const PAYLOAD: usize = 7;
        let expected = (LIMIT / PAYLOAD) * PAYLOAD;
        let (tx, mut rx) = channel::<Vec<u8>>(LIMIT);
        let senders: Vec<_> = (0..8)
            .map(|_| {
                let tx = tx.clone();
                thread::spawn(move || {
                    let mut accepted = 0usize;
                    // A size that does not divide the budget, so the last reservation must be
                    // refused on the byte count, not on a message count.
                    while tx.try_send(payload(PAYLOAD)).is_ok() {
                        accepted += PAYLOAD;
                    }
                    accepted
                })
            })
            .collect();
        let accepted: usize = senders.into_iter().map(|t| t.join().unwrap()).sum();

        assert_eq!(
            accepted, expected,
            "the budget filled to capacity, never over it"
        );
        assert_eq!(rx.in_flight_bytes(), expected);

        let received: usize = std::iter::from_fn(|| rx.try_recv().ok())
            .map(|m| m.len())
            .sum();
        assert_eq!(received, expected);
        assert_eq!(rx.in_flight_bytes(), 0);
    }

    /// The async receive path yields queued messages in order, releases their bytes back to the
    /// budget, and returns `None` once every sender is gone and the queue is drained.
    #[tokio::test]
    async fn recv_yields_messages_then_none_on_disconnect() {
        let (tx, mut rx) = channel::<Vec<u8>>(10);
        tx.try_send(payload(4)).unwrap();
        tx.try_send(payload(6)).unwrap();
        assert_eq!(rx.in_flight_bytes(), 10);

        assert_eq!(rx.recv().await.unwrap(), payload(4));
        assert_eq!(rx.in_flight_bytes(), 6);
        assert_eq!(rx.recv().await.unwrap().len(), 6);
        assert_eq!(rx.in_flight_bytes(), 0);

        // Nothing queued and senders still alive: `recv` waits rather than disconnecting.
        // (Dropping this future — as `tokio::time::timeout` does on expiry — must not lose the
        // message sent meanwhile.)
        let tx2 = tx.clone();
        thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(50));
            tx2.try_send(payload(3)).unwrap();
        });
        let received = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("the concurrent send must wake the receiver");
        assert_eq!(received.unwrap().len(), 3);

        drop(tx);
        assert!(rx.recv().await.is_none(), "disconnected receivers get None");
    }
}
