using System;
using System.Threading;
using WireGuardSharp.Core;

namespace WireGuardSharp.Security;

/// <summary>
/// RFC 6479 anti-replay filter using a sliding window
/// Implements a bitmap-based approach for efficient duplicate detection
/// </summary>
public class ReplayFilter
{
    private const int WindowSize = Constants.ReplayWindowSize;
    private const int BitmapSize = WindowSize / 64; // 64 bits per ulong
    private const int BitmapMask = BitmapSize - 1;

    private readonly object _lock = new();
    private ulong _lastCounter;
    private readonly ulong[] _bitmap = new ulong[BitmapSize];

    /// <summary>
    /// Validate that a counter has not been seen before and is within the window
    /// Thread-safe.
    /// </summary>
    public bool ValidateCounter(ulong counter)
    {
        lock (_lock)
        {
            // Reject if counter is zero
            if (counter == 0)
                return false;

            // If counter is greater than last seen, it's valid (but don't mark yet)
            if (counter > _lastCounter)
                return true;

            // Check if counter is within the replay window
            var diff = _lastCounter - counter;
            if (diff >= WindowSize)
                return false; // Too old

            // Check bitmap to see if we've seen this counter
            var bitIndex = (int)(counter & 63); // counter % 64
            var bitmapIndex = (int)((counter / 64) & BitmapMask);
            var mask = 1UL << bitIndex;

            return (_bitmap[bitmapIndex] & mask) == 0; // Not seen before
        }
    }

    /// <summary>
    /// Mark a counter as seen. Call this AFTER successful decryption.
    /// Thread-safe.
    /// </summary>
    public void MarkSeen(ulong counter)
    {
        lock (_lock)
        {
            if (counter > _lastCounter)
            {
                // Advance window
                var diff = counter - _lastCounter;

                // If we jumped more than window size, clear everything
                if (diff >= WindowSize)
                {
                    Array.Clear(_bitmap);
                }
                else
                {
                    // Shift bitmap forward
                    var bitsToShift = (int)diff;
                    var wordsToShift = bitsToShift / 64;
                    var bitsInWord = bitsToShift % 64;

                    // Shift by whole words
                    if (wordsToShift > 0)
                    {
                        for (int i = BitmapSize - 1; i >= wordsToShift; i--)
                        {
                            _bitmap[i] = _bitmap[i - wordsToShift];
                        }
                        for (int i = 0; i < wordsToShift; i++)
                        {
                            _bitmap[i] = 0;
                        }
                    }

                    // Shift by remaining bits
                    if (bitsInWord > 0)
                    {
                        for (int i = BitmapSize - 1; i > 0; i--)
                        {
                            _bitmap[i] = (_bitmap[i] << bitsInWord) | (_bitmap[i - 1] >> (64 - bitsInWord));
                        }
                        _bitmap[0] <<= bitsInWord;
                    }
                }

                _lastCounter = counter;
            }

            // Mark this counter as seen
            var bitIndex = (int)(counter & 63);
            var bitmapIndex = (int)((counter / 64) & BitmapMask);
            _bitmap[bitmapIndex] |= 1UL << bitIndex;
        }
    }

    /// <summary>
    /// Reset the replay filter
    /// </summary>
    public void Reset()
    {
        lock (_lock)
        {
            _lastCounter = 0;
            Array.Clear(_bitmap);
        }
    }
}
