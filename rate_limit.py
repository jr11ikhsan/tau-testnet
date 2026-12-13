"""Token buckets for the RPC limiter and for limits on each key."""
import threading
import time
from collections import OrderedDict


class TokenBucket:
    """Token bucket over an injected clock.

    The clock is a parameter because the two transports measure time
    differently: the WebSocket loop runs under trio and must use
    `trio.current_time()`, while the TCP handler is a plain thread using
    `time.monotonic()`.

    Not thread-safe: the caller holds a lock or owns the instance alone.
    """

    __slots__ = ("capacity", "refill_per_second", "_tokens", "_last")

    def __init__(self, capacity: float, refill_per_second: float, now: float):
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self._tokens = capacity
        self._last = now

    def _refill(self, now: float) -> None:
        elapsed = max(0.0, now - self._last)
        self._last = now
        self._tokens = min(self.capacity, self._tokens + elapsed * self.refill_per_second)

    def take(self, now: float) -> bool:
        """Consume one token. False when the caller is over budget."""
        self._refill(now)
        if self._tokens < 1.0:
            return False
        self._tokens -= 1.0
        return True

    def has_credit(self, now: float) -> bool:
        self._refill(now)
        return self._tokens > 0.0

    def charge(self, amount: float, now: float) -> None:
        """Deduct `amount`. The balance can go below zero."""
        self._refill(now)
        self._tokens -= amount

    def balance(self, now: float) -> float:
        self._refill(now)
        return self._tokens


class KeyedBuckets:
    """One TokenBucket for each key, behind one lock.

    At most `max_keys` buckets stay. The key used least recently goes first.
    """

    def __init__(self, capacity: float, refill_per_second: float, max_keys: int,
                 clock=time.monotonic):
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.max_keys = max_keys
        self.clock = clock
        self._buckets: "OrderedDict[str, TokenBucket]" = OrderedDict()
        self._inflight: dict[str, float] = {}
        self._lock = threading.Lock()

    def _bucket(self, key: str, now: float) -> TokenBucket:
        bucket = self._buckets.get(key)
        if bucket is None:
            bucket = TokenBucket(self.capacity, self.refill_per_second, now)
            self._buckets[key] = bucket
            while len(self._buckets) > self.max_keys:
                self._buckets.popitem(last=False)
        else:
            self._buckets.move_to_end(key)
        return bucket

    def admit(self, key: str) -> bool:
        """True when the bucket of `key` is above zero. Takes nothing."""
        with self._lock:
            now = self.clock()
            return self._bucket(key, now).has_credit(now)

    def charge(self, key: str, amount: float) -> None:
        with self._lock:
            now = self.clock()
            self._bucket(key, now).charge(amount, now)

    def reserve(self, key: str, amount: float) -> bool:
        """Atomically hold `amount` of in-flight work for `key`.

        Copies judged at the same time each do the work, so an
        admit check that takes nothing lets every concurrent copy
        through before the first charge lands. A reservation counts
        against the balance until settle, so concurrent copies meet
        the same bound serial copies do.
        """
        with self._lock:
            now = self.clock()
            if self._bucket(key, now).balance(now) - \
                    self._inflight.get(key, 0.0) <= 0:
                return False
            self._inflight[key] = self._inflight.get(key, 0.0) + amount
            return True

    def settle(self, key: str, reserved: float, actual: float) -> None:
        """Release a reservation and charge the actual elapsed work."""
        with self._lock:
            now = self.clock()
            left = self._inflight.get(key, 0.0) - reserved
            if left > 0:
                self._inflight[key] = left
            else:
                self._inflight.pop(key, None)
            if actual:
                self._bucket(key, now).charge(actual, now)

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()
            self._inflight.clear()

    def __contains__(self, key: str) -> bool:
        with self._lock:
            return key in self._buckets

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)


class SharedBucket:
    """One TokenBucket shared by every key, behind one lock.

    The aggregate counterpart of KeyedBuckets: where a keyed bucket
    bounds one sender's share, this bounds the total charged by all
    senders together, however many keys they spread over.
    """

    def __init__(self, capacity: float, refill_per_second: float,
                 clock=time.monotonic):
        self.capacity = capacity
        self.refill_per_second = refill_per_second
        self.clock = clock
        self._bucket = TokenBucket(capacity, refill_per_second, clock())
        self._inflight = 0.0
        self._lock = threading.Lock()

    def admit(self) -> bool:
        """True when the shared balance is above zero. Takes nothing."""
        with self._lock:
            return self._bucket.has_credit(self.clock())

    def charge(self, amount: float) -> None:
        with self._lock:
            self._bucket.charge(amount, self.clock())

    def reserve(self, amount: float) -> bool:
        """Atomically hold `amount` of in-flight work, all keys together."""
        with self._lock:
            if self._bucket.balance(self.clock()) - self._inflight <= 0:
                return False
            self._inflight += amount
            return True

    def settle(self, reserved: float, actual: float) -> None:
        """Release a reservation and charge the actual elapsed work."""
        with self._lock:
            self._inflight = max(0.0, self._inflight - reserved)
            if actual:
                self._bucket.charge(actual, self.clock())

    def clear(self) -> None:
        with self._lock:
            self._bucket = TokenBucket(self.capacity,
                                       self.refill_per_second, self.clock())
            self._inflight = 0.0
