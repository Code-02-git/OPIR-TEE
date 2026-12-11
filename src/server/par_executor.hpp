#pragma once
// One long-lived thread that runs every OpenMP parallel region of the
// enclave (record decryption, ParOMap's bulk load and batch operations).
//
// Why. OpenMP keeps its per-thread state on the thread that opens a parallel
// region (the "root"):
//   * omp_set_num_threads() only changes the calling thread's thread count,
//     so setting it once in the Enclave constructor did not apply to the
//     host threads that later ran lookup batches and updates; they used the
//     runtime default (all cores, or min(TCSNum, cores) inside SGX), so
//     --threads and the TCS budget check did not describe what ran.
//   * Inside SGX, each ECALL thread that led a lookup batch got a fresh team
//     from sgx_omp: worker threads were created (an OCALL, a new host thread
//     and a TCS each) and torn down again for every batch. Measured in SGX
//     simulation: 114 worker threads created for 8 clients x 64 queries,
//     against none with this executor.
// Running all parallel work on this one thread makes it the only root: the
// enclave keeps one team of exactly `threads` OpenMP threads (this one
// included) for its whole life, whichever host thread asked for the work.
//
// At start-up the thread runs one empty parallel region. That creates the
// team (so the first real batch does not pay for it) and measures it:
// TeamSize() is the number of threads that actually ran the region. Inside
// SGX each of them is an sgx_pthread on its own TCS, so this is direct
// evidence of how many threads the enclave's parallel regions get.
//
// Run() is synchronous: the caller blocks until the job has finished, so the
// caller's locks keep their meaning. Jobs from different callers run one at
// a time. Exceptions are carried back by type and message (the SGX C++
// runtime has no std::exception_ptr).

#include <omp.h>

#include <condition_variable>
#include <functional>
#include <mutex>
#include <stdexcept>
#include <string>

#ifdef OPIR_ENCLAVE
#include <pthread.h>  // sgx_pthread: the thread enters the enclave on a TCS
#else
#include <thread>
#endif

namespace opir {

// Runs one parallel region on the calling thread and returns how many threads
// ran it. Defined in enclave.cpp, which every build compiles with OpenMP
// (this header is also included by code compiled without it).
int MeasureOpenMPTeam();

class ParExecutor {
 public:
  // threads: OpenMP threads of every parallel region (0 = runtime default).
  explicit ParExecutor(uint32_t threads) : threads_(threads) {
#ifdef OPIR_ENCLAVE
    if (pthread_create(&thread_, nullptr, &ParExecutor::Entry, this) != 0) {
      throw std::runtime_error("could not start the enclave worker thread");
    }
#else
    thread_ = std::thread([this] { Loop(); });
#endif
    std::unique_lock<std::mutex> lk(mu_);
    cv_.wait(lk, [this] { return started_; });
  }

  ~ParExecutor() {
    {
      std::lock_guard<std::mutex> lk(mu_);
      stop_ = true;
    }
    cv_.notify_all();
#ifdef OPIR_ENCLAVE
    pthread_join(thread_, nullptr);
#else
    if (thread_.joinable()) thread_.join();
#endif
  }

  // Threads that ran the start-up parallel region (see above).
  int TeamSize() const { return team_size_; }

  ParExecutor(const ParExecutor&) = delete;
  ParExecutor& operator=(const ParExecutor&) = delete;

  // Runs job() on the executor thread and waits for it. Rethrows a failure
  // as std::invalid_argument, std::logic_error or std::runtime_error.
  void Run(const std::function<void()>& job) {
    std::lock_guard<std::mutex> one_at_a_time(run_mu_);
    std::unique_lock<std::mutex> lk(mu_);
    job_ = &job;
    done_ = false;
    cv_.notify_all();
    cv_.wait(lk, [this] { return done_; });
    job_ = nullptr;
    const Failure f = failure_;
    const std::string msg = std::move(failure_msg_);
    failure_ = Failure::kNone;
    failure_msg_.clear();
    lk.unlock();
    switch (f) {
      case Failure::kNone:
        return;
      case Failure::kInvalidArgument:
        throw std::invalid_argument(msg);
      case Failure::kLogic:
        throw std::logic_error(msg);
      case Failure::kRuntime:
        throw std::runtime_error(msg);
    }
  }

 private:
  enum class Failure { kNone, kInvalidArgument, kLogic, kRuntime };

#ifdef OPIR_ENCLAVE
  static void* Entry(void* self) {
    static_cast<ParExecutor*>(self)->Loop();
    return nullptr;
  }
#endif

  void Loop() {
    if (threads_ > 0) omp_set_num_threads(static_cast<int>(threads_));
    const int team = MeasureOpenMPTeam();
    std::unique_lock<std::mutex> lk(mu_);
    team_size_ = team;
    started_ = true;
    cv_.notify_all();
    for (;;) {
      cv_.wait(lk, [this] { return stop_ || (job_ != nullptr && !done_); });
      if (stop_) return;
      const std::function<void()>* job = job_;
      lk.unlock();
      Failure f = Failure::kNone;
      std::string msg;
      try {
        (*job)();
      } catch (const std::invalid_argument& e) {
        f = Failure::kInvalidArgument;
        msg = e.what();
      } catch (const std::logic_error& e) {
        f = Failure::kLogic;
        msg = e.what();
      } catch (const std::exception& e) {
        f = Failure::kRuntime;
        msg = e.what();
      } catch (...) {
        f = Failure::kRuntime;
        msg = "enclave worker: unknown failure";
      }
      lk.lock();
      failure_ = f;
      failure_msg_ = std::move(msg);
      done_ = true;
      cv_.notify_all();
    }
  }

  const uint32_t threads_;
  std::mutex run_mu_;  // one job at a time
  std::mutex mu_;
  std::condition_variable cv_;
  const std::function<void()>* job_ = nullptr;
  bool done_ = false;
  bool stop_ = false;
  bool started_ = false;
  int team_size_ = 0;
  Failure failure_ = Failure::kNone;
  std::string failure_msg_;
#ifdef OPIR_ENCLAVE
  pthread_t thread_{};
#else
  std::thread thread_;
#endif
};

}  // namespace opir
