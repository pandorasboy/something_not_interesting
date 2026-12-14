#include "gt403/ordered_tree_insert_forward.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
using namespace gt403::OrderedTreeInsertForward;
int main(int argc,char** argv){
    if(argc!=3)return 1;
    std::ifstream f(argv[1]);std::string magic;
    if(!(f>>magic)||magic!="gt403-ordered-tree-insert-forward-v1")return 2;
    f>>std::hex;std::map<U,std::set<unsigned>> seen;U va,obj,key,query,root,end,hint,fresh;unsigned seed,kind,n,ne,ni;
    auto read=[&](Bytes& b){for(auto& x:b){unsigned w;if(!(f>>w)||w>255)return false;x=std::uint8_t(w);}return true;};
    while(f>>va){
        if(!(f>>seed>>kind>>obj>>key>>query>>root>>end>>hint>>n>>fresh)||seed>=32||kind>1||n>7||!seen[va].insert(seed).second)return 3;
        std::map<U,Node> nodes;
        for(unsigned j=0;j<n;++j){U v;Node node{};if(!(f>>v>>node.key>>node.left>>node.right)||!nodes.emplace(v,node).second)return 4;}
        Bytes before(64),node(96),after(64),after_node(96),want_obj(64),want_node(96);U want;
        if(!read(before)||!read(node)||!read(after)||!read(after_node)||!(f>>want)||!read(want_obj)||!read(want_node)||!(f>>ne)||ne>n+5)return 5;
        std::vector<Event> events(ne);for(auto& e:events)for(auto& x:e)if(!(f>>x))return 6;
        if(!(f>>ni)||ni>1)return 7;
        std::vector<InsertEvent> insert(ni);for(auto& e:insert)for(auto& x:e)if(!(f>>x))return 8;
        auto got=Apply(obj,key,query,root,end,hint,nodes,fresh,before,node,after,after_node);
        if(got.value!=want||got.object!=want_obj||got.node!=want_node||got.compares!=events||got.insert!=insert){
            std::cerr<<"mismatch "<<va<<" "<<seed<<"\n";return 9;
        }
    }
    if(!f.eof()||seen.empty()||seen.size()!=std::stoull(argv[2]))return 10;
    for(const auto& item:seen)if(item.second.size()!=32)return 11;
    std::cout<<"models="<<seen.size()<<" comparisons="<<seen.size()*32<<"\n";
}
