// Copyright (c) 2016-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_UTIL_THREADINTERRUPT_H
#define BITCOIN_UTIL_THREADINTERRUPT_H

#include <sync.h>
#include <threadsafety.h>

#include <atomic>
#include <chrono>
#include <condition_variable>

/**
 * A helper class for interruptible sleeps. Calling operator() will interrupt
 * any current sleep, and after that point operator bool() will return true
 * until reset.
 *
 * This class should not be used in a signal handler. It uses thread
 * synchronization primitives that are not safe to use with signals. If sending
 * an interrupt from a signal handler is necessary, the \ref SignalInterrupt
 * class can be used instead.
 */

class CThreadInterrupt
{
public:
    using Clock = std::chrono::steady_clock;
    CThreadInterrupt();
    explicit operator bool() const;
    void operator()() EXCLUSIVE_LOCKS_REQUIRED(!mut);
    void reset();
    bool sleep_for(Clock::duration rel_time) EXCLUSIVE_LOCKS_REQUIRED(!mut);

private:
    std::condition_variable cond;
    Mutex mut;
    std::atomic<bool> flag;
};

/**
 * Lightweight condition-variable signal for worker threads that sleep until
 * pending work is queued, a timeout expires, or shutdown interrupts the wait.
 */
class WorkWakeup
{
    Mutex m_mutex;
    std::condition_variable m_cv;
    bool m_pending GUARDED_BY(m_mutex){false};
    bool m_interrupted GUARDED_BY(m_mutex){false};

public:
    void Notify() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        {
            LOCK(m_mutex);
            m_pending = true;
        }
        m_cv.notify_one();
    }
    void Clear() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_pending = false;
    }
    bool WaitUntil(std::chrono::steady_clock::time_point deadline) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        WAIT_LOCK(m_mutex, lock);
        m_cv.wait_until(lock, deadline, [this]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
            return m_pending || m_interrupted;
        });
        return !m_interrupted;
    }
    void Interrupt() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        {
            LOCK(m_mutex);
            m_interrupted = true;
        }
        m_cv.notify_all();
    }
    void ResetInterrupt() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex)
    {
        LOCK(m_mutex);
        m_interrupted = false;
    }
};

#endif // BITCOIN_UTIL_THREADINTERRUPT_H
