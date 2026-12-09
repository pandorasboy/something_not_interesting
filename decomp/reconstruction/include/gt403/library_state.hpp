#pragma once
#include <cstdint>
#include <string_view>
#include <stdexcept>
namespace gt403::library_state {
using Word=std::uint64_t;
struct Memory {
    virtual ~Memory()=default;
    virtual Word load(Word address)=0;
    virtual void store(Word address,Word value)=0;
};
enum class Rule { job_step_copy, deque_copy, deque_zero };
struct LibraryStateModel {
    Word va;
    std::string_view native_symbol;
    Rule rule;
    // Successful-access raw word effects. Neither ownership transfer,
    // lifetime creation nor complete object extent is implied.
    void apply(Memory& memory,Word owner,Word source) const {
        switch(rule) {
        case Rule::job_step_copy:
            // Original LDP/STP pairs read both words before either write.
            for(unsigned offset=0;offset<32;offset+=16) {
                const auto a=memory.load(source+offset);
                const auto b=memory.load(source+offset+8);
                memory.store(owner+96+offset,a);
                memory.store(owner+96+offset+8,b);
            }
            memory.store(owner+128,memory.load(source+32));
            return;
        case Rule::deque_copy:
            for(unsigned offset=0;offset<32;offset+=8)
                memory.store(owner+offset,memory.load(source+offset));
            return;
        case Rule::deque_zero:
            for(unsigned offset=0;offset<32;offset+=8)memory.store(owner+offset,0);
            return;
        }
        throw std::logic_error("unknown library state operation");
    }
};
}
