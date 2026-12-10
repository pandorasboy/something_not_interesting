#include "gt403/deque_subtract.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <tuple>

using namespace gt403::DequeSubtractModel;
static auto fields(const Iterator& i) { return std::tie(i.current,i.first,i.last,i.node); }
int main(int argc,char** argv) {
    if (argc!=2) return 2;
    std::ifstream f(argv[1]);
    std::string magic;
    if (!std::getline(f,magic) || magic!="gt403-deque-subtract-v1") return 2;
    unsigned va,seed,assign,count;
    std::uint64_t size,nodes;
    std::int64_t delta;
    std::set<std::tuple<unsigned,unsigned,std::uint64_t,std::int64_t>> cases;
    std::set<unsigned> roots;
    while (f>>va>>seed>>assign>>size>>count>>delta>>nodes) {
        Blocks blocks{};
        for (auto& b:blocks) if (!(f>>b)) return 2;
        Iterator input{},expected{};
        if (!(f>>input.current>>input.first>>input.last>>input.node
               >>expected.current>>expected.first>>expected.last>>expected.node)) return 2;
        if (seed>1 || assign>1 || size==0 || count!=512/size ||
            !cases.emplace(va,seed,(input.current-input.first)/size,delta).second) return 2;
        roots.insert(va);
        const auto old=input;
        Iterator actual{};
        if (assign) {
            auto& reference=subtract_assign(input,delta,size,nodes,blocks);
            if (&reference!=&input) return 1;
            actual=input;
        } else {
            actual=subtract(input,delta,size,nodes,blocks);
            if (fields(input)!=fields(old)) return 1;
        }
        if (fields(actual)!=fields(expected)) {
            std::cerr<<"native mismatch at "<<std::hex<<va<<std::dec<<" seed "<<seed<<" delta "<<delta<<"\n";
            return 1;
        }
    }
    if (!f.eof() || cases.size()!=882 || roots.size()!=21) return 2;
    std::cout<<cases.size()<<" direct native/compiled C++ deque subtraction cases passed\n";
}
