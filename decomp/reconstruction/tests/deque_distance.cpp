#include "gt403/container_models.hpp"
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>

using namespace gt403::containers;
using Word=std::uint64_t;
template<class T> void read(std::istream& stream,T& value) {
    if(!(stream>>value))throw std::runtime_error("invalid deque distance fixture");
}
int main(int argc,char** argv) {
    if(argc!=2)return 1;
    try {
        std::ifstream stream(argv[1]);
        std::string tag;
        read(stream,tag);
        if(tag!="gt403-deque-distance-v1")throw std::runtime_error("invalid fixture schema");
        stream>>std::hex;
        Word count=0;
        std::set<Word> roots;
        std::set<std::array<Word,3>> cases;
        for(;;) {
            read(stream,tag);
            if(tag=="end") {
                Word expected=0;read(stream,expected);
                if(expected!=count||count!=80||roots!=std::set<Word>{0x15bedc0,0x160d29c,0x167d828,0x1687e6c,0x168e0d0}||stream>>tag)
                    throw std::runtime_error("deque distance fixture count/root mismatch");
                break;
            }
            if(tag!="case")throw std::runtime_error("invalid deque distance case");
            Word va=0,seed=0,scenario=0,element_bytes=0,block_elements=0,result=0;
            DequeIteratorFields first,last;
            read(stream,va);read(stream,seed);read(stream,scenario);read(stream,element_bytes);read(stream,block_elements);
            read(stream,first.current);read(stream,first.first);read(stream,first.last);read(stream,first.node);
            read(stream,last.current);read(stream,last.first);read(stream,last.last);read(stream,last.node);
            read(stream,result);
            if(seed>1||scenario>7||!cases.emplace(std::array<Word,3>{va,seed,scenario}).second||!element_bytes||!block_elements)
                throw std::runtime_error("invalid deque distance inputs");
            auto actual=DequeDistanceModel::distance(first,last,element_bytes,block_elements);
            const auto expected=(result&(Word{1}<<63))
                ?-static_cast<std::int64_t>((~result)+1):static_cast<std::int64_t>(result);
            if(actual!=expected) {
                std::cerr<<"deque distance semantic/native mismatch at "<<std::hex<<va<<" seed "<<seed
                         <<": "<<std::dec<<actual<<" != "<<expected<<"\n";
                return 1;
            }
            roots.insert(va);++count;
        }
        std::cout<<std::dec<<count<<" deque distance semantic/native cases passed\n";
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<"\n";return 1;
    }
}
