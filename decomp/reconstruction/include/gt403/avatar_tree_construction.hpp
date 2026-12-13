#pragma once
#include <array>
#include <cstdint>
#include <cstring>
#include <stdexcept>
#include <utility>
#include <vector>

namespace gt403 {
// Independent bounded byte-storage model, not native object declarations.
struct AvatarTreeConstructionModel {
    using Address = std::uint64_t;
    using Bytes = std::vector<std::uint8_t>;
    using Pair = std::pair<std::int32_t, std::uint32_t>;
    Address object, first_node;
    Bytes receiver;
    std::array<Bytes, 9> nodes;
    unsigned used = 0;
    Address header() const { return object + 0xa8; }
    Bytes& storage(Address a) {
        if (a == header()) return receiver;
        if (a < first_node || (a-first_node)%0x100 || (a-first_node)/0x100 >= nodes.size())
            throw std::runtime_error("invalid bounded node");
        return nodes.at((a-first_node)/0x100);
    }
    std::size_t offset(Address a, unsigned off) const { return (a == header() ? 0xa8 : 0) + off; }
    static Address read(const Bytes& b, std::size_t o, unsigned n) {
        Address x = 0;
        for (unsigned i=0;i<n;++i) x |= Address(b.at(o+i)) << (8*i);
        return x;
    }
    static void write(Bytes& b, std::size_t o, Address x, unsigned n) {
        for (unsigned i=0;i<n;++i) b.at(o+i)=std::uint8_t(x>>(8*i));
    }
    Address get(Address a, unsigned o, unsigned n=8) { return read(storage(a),offset(a,o),n); }
    void put(Address a,unsigned o,Address x,unsigned n=8) { write(storage(a),offset(a,o),x,n); }
    Address root() { return get(header(),8); }
    Address parent(Address a) { return get(a,8); }
    Address left(Address a) { return get(a,16); }
    Address right(Address a) { return get(a,24); }
    bool red(Address a) { return a && get(a,0,4)==0; }
    void black(Address a) { put(a,0,1,4); }
    void make_red(Address a) { put(a,0,0,4); }
    std::int32_t key(Address a) {
        std::uint32_t word=std::uint32_t(get(a,32,4));
        std::int32_t k;
        std::memcpy(&k,&word,sizeof k);
        return k;
    }
    void rotate(Address a, bool l) {
        const unsigned inner=l?16:24, outer=l?24:16;
        const Address b=get(a,outer), c=get(b,inner), p=parent(a);
        put(a,outer,c);
        if(c)put(c,8,a);
        put(b,8,p);
        if(a==root())put(header(),8,b);
        else if(a==left(p))put(p,16,b);
        else put(p,24,b);
        put(b,inner,a);
        put(a,8,b);
    }
    void insert(Pair kv) {
        Address p=header(), cur=root();
        bool l=true;
        while(cur) {
            p=cur;
            if(kv.first==key(cur))return;
            l=kv.first<key(cur);
            cur=l?left(cur):right(cur);
        }
        if(used>=nodes.size())throw std::runtime_error("fixture exhausted");
        Address x=first_node+0x100*used++;
        make_red(x);
        put(x,8,p);put(x,16,0);put(x,24,0);
        put(x,32,std::uint32_t(kv.first),4);put(x,36,kv.second,4);
        put(p,l?16:24,x);
        if(p==header()) {
            put(header(),8,x);put(header(),24,x);
        } else if(l && p==left(header()))put(header(),16,x);
        else if(!l && p==right(header()))put(header(),24,x);
        while(x!=root() && red(parent(x))) {
            Address a=parent(x), g=parent(a);
            const bool pl=a==left(g);
            const Address uncle=pl?right(g):left(g);
            if(red(uncle)) {
                black(a);black(uncle);make_red(g);x=g;
            } else {
                if(x==(pl?right(a):left(a))) {
                    x=a;rotate(x,pl);a=parent(x);g=parent(a);
                }
                black(a);make_red(g);rotate(g,!pl);
            }
        }
        black(root());
        put(header(),32,used);
    }
    void construct(unsigned kind, Address vp1, Address vp2, const std::vector<Pair>& pairs) {
        auto z=[&](unsigned o,unsigned n){for(unsigned i=0;i<n;++i)receiver.at(o+i)=0;};
        if(kind) {
            write(receiver,0,vp1,8);z(8,6);z(0x8c,1);z(0x10,16);
            z(0x78,16);z(0x90,16);
        }
        put(header(),0,0);put(header(),8,0);put(header(),16,header());put(header(),24,header());put(header(),32,0);
        for(auto kv:pairs)insert(kv);
        if(kind) {z(0x28,8);write(receiver,0x88,0xffffffff,4);}
        if(kind==2) {
            z(0xd0,0x48);write(receiver,0x118,~Address(0),8);
            write(receiver,0x120,200,4);z(0x124,1);write(receiver,0,vp2,8);
        }
    }
};
}
