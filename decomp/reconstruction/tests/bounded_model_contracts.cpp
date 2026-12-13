// Host-only contract tests for already verified models; no new native credit.
#include "gt403/tree_copy_bulk.hpp"
#include "gt403/avatar_hand_rotation.hpp"
#include <iostream>
#include <stdexcept>

namespace {
void require(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}
template<class F> void rejects(F f, const char* message) {
    try { f(); } catch (const std::invalid_argument&) { return; }
    throw std::runtime_error(message);
}
namespace tree = gt403::TreeCopyBulkModel;
namespace hand = gt403::AvatarHandRotationModel;
constexpr tree::U receiver=0x1000, parent=0x1008, allocation=0x2000, copy=0x3000;
constexpr std::size_t payload=9;
tree::Bytes node(tree::U left, tree::U right, unsigned color, unsigned seed) {
    tree::Bytes b(payload+64);
    for (std::size_t i=0;i<b.size();++i) b[i]=static_cast<std::uint8_t>(seed+i*7);
    tree::Write(b,0,color,4);
    tree::Write(b,8,0xdead);
    tree::Write(b,16,left);
    tree::Write(b,24,right);
    return b;
}
std::vector<tree::Node> destinations(std::size_t n) {
    std::vector<tree::Node> result;
    for(std::size_t i=0;i<n;++i) result.push_back({0x8000+i*0x1000,tree::Bytes(payload+64,0xa5)});
    return result;
}
void verify_trees() {
    // All nonempty ancestor-closed subsets of the seven-position binary tree.
    // The expected node order is computed independently using an explicit stack.
    unsigned valid=0;
    for (unsigned mask=1;mask<128;mask+=2) {
        bool closed=true;
        for(unsigned i=1;i<7;++i) if((mask&(1u<<i))&&!(mask&(1u<<((i-1)/2)))) closed=false;
        if(!closed) continue;
        ++valid;
        auto at=[&](unsigned i)->tree::U {return i<7&&(mask&(1u<<i)) ? 0x4000+i*0x100 : 0;};
        std::map<tree::U,tree::Bytes> source;
        for(unsigned i=0;i<7;++i) if(at(i)) source.emplace(at(i),node(at(2*i+1),at(2*i+2),i%2,i+1));
        const auto snapshot=source;
        std::vector<unsigned> pending{0},order;
        while(!pending.empty()) {
            unsigned i=pending.back();pending.pop_back();order.push_back(i);
            if(at(2*i+1))pending.push_back(2*i+1);
            if(at(2*i+2))pending.push_back(2*i+2);
        }
        for(tree::U boundary:{tree::U(0),copy}) {
            auto dest=destinations(source.size());
            std::map<tree::U,tree::U> mapping;
            for(std::size_t i=0;i<order.size();++i) mapping.emplace(at(order[i]),dest[i].address);
            mapping.emplace(0,0);
            auto result=tree::Copy(source,dest,receiver,allocation,boundary,payload).run(at(0),parent);
            require(result.root==dest.front().address,"root");
            require(source==snapshot,"source modified");
            std::vector<tree::Event> expected;
            for(std::size_t k=0;k<order.size();++k) {
                unsigned i=order[k];auto p=at(i);auto dst=dest[k].address;
                expected.push_back({0,allocation,receiver,1,dst});
                if(boundary)expected.push_back({1,boundary,dst+32,p+32,payload});
                tree::Bytes want(payload+64,0xa5);
                const auto& from=source.at(p);
                tree::Write(want,0,tree::Read(from,0,4),4);
                tree::Write(want,8,i?mapping.at(at((i-1)/2)):parent);
                tree::Write(want,16,mapping.at(at(2*i+1)));
                tree::Write(want,24,mapping.at(at(2*i+2)));
                for(std::size_t j=32;j<32+payload;++j)want[j]=from[j];
                require(want==dest[k].bytes,"node bytes, padding or topology");
            }
            require(result.events==expected,"boundary order");
        }
    }
    require(valid==25,"shape enumeration");
    std::map<tree::U,tree::Bytes> one{{0x4000,node(0,0,1,1)}};
    auto d=destinations(1);
    rejects([&]{tree::Copy(one,d,receiver,allocation,0,payload).run(0,parent);},"null root accepted");
    rejects([&]{tree::Copy(one,d,receiver,allocation,0,0).run(0x4000,parent);},"zero payload accepted");
    rejects([&]{tree::Copy(one,d,receiver,allocation,0,1025).run(0x4000,parent);},"oversized payload accepted");
    auto cyclic=one;tree::Write(cyclic.at(0x4000),16,0x4000);
    rejects([&]{tree::Copy(cyclic,d,receiver,allocation,0,payload).run(0x4000,parent);},"cycle accepted");
    auto invalid=one;tree::Write(invalid.at(0x4000),0,2,4);
    rejects([&]{tree::Copy(invalid,d,receiver,allocation,0,payload).run(0x4000,parent);},"invalid color accepted");
    auto wrong=destinations(2);
    rejects([&]{tree::Copy(one,wrong,receiver,allocation,0,payload).run(0x4000,parent);},"mismatched allocation count accepted");
    auto disconnected=one;disconnected.emplace(0x4100,node(0,0,0,2));
    rejects([&]{tree::Copy(disconnected,wrong,receiver,allocation,0,payload).run(0x4000,parent);},"disconnected tree accepted");
    auto short_node=destinations(1);short_node[0].bytes.pop_back();
    rejects([&]{tree::Copy(one,short_node,receiver,allocation,0,payload).run(0x4000,parent);},"short destination accepted");
}
void verify_hand() {
    // Deliberately simple synthetic literal/return values; no Android libm claim.
    const std::array<float,6> literals{0,360,-360,1,1,0};
    const hand::Pair base{1,2}, offset{3,4}, scale{2,3};
    const std::array<float,4> params{2,3,5,6};
    const std::array<hand::Event,4> calls{{
        {0,hand::Bits(0),hand::Bits(1)}, {1,hand::Bits(0),hand::Bits(0)},
        {0,hand::Bits(0),hand::Bits(0)}, {1,hand::Bits(0),hand::Bits(1)}
    }};
    require(hand::Calculate(0,0,0,base,offset,scale,params,literals,calls)==hand::Pair{21,41},"offset geometry");
    require(hand::Calculate(1,0,0,base,offset,scale,params,literals,calls)==hand::Pair{-3,-13},"default geometry");
    rejects([&]{hand::Calculate(2,0,0,base,offset,scale,params,literals,calls);},"invalid kind accepted");
    rejects([&]{hand::Calculate(0,2,0,base,offset,scale,params,literals,calls);},"invalid flag accepted");
    for(unsigned i=0;i<4;++i) {
        auto wrong=calls;wrong[i][0]^=1;
        rejects([&]{hand::Calculate(0,0,0,base,offset,scale,params,literals,wrong);},"wrong trig order accepted");
        wrong=calls;wrong[i][1]=hand::Bits(1);
        rejects([&]{hand::Calculate(0,0,0,base,offset,scale,params,literals,wrong);},"wrong trig argument accepted");
    }
}
}
int main() {
    try {verify_trees();verify_hand();}
    catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
    std::cout<<"bounded model host contracts passed\n";
}
