#pragma once
#include <algorithm>
#include <cmath>
#include <cstdint>
namespace stock_music_buffered {
constexpr double kLeadMs=180.0;
// Match the native accumulator cap and subtract the late fraction of a
// column. All notes in a chord receive the same monotonic deadline.
inline double deadline(double now,float accumulator,float interval,int delta) {
    const double step=interval*1000.;
    if(!std::isfinite(now)||!std::isfinite(step)||step<25||step>2000||
       !std::isfinite(accumulator)||delta<0||delta>100)return now+kLeadMs;
    const double after=std::min(2*step,accumulator*1000.+delta);
    return now+kLeadMs-std::max(0.,after-step);
}
inline int delayMs(double target,double now) {
    if(!std::isfinite(target)||!std::isfinite(now))return -1;
    const double delay=target-now;
    return delay>=15.&&delay<=300.?static_cast<int>(std::lround(delay)):-1;
}
}
