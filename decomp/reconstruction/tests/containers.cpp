#include "gt403/container_models.hpp"
#include <array>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
using namespace gt403::containers;
using Word=std::uint64_t;
using Words=std::array<Word,6>;
template<class T> void read(std::istream& f,T& out) {
    if(!(f>>out))throw std::runtime_error("invalid container fixture");
}
bool semantic_case(const std::string& mode,Word stride,Handle obj,Handle arg,
                   const Words& before,const Words& other,const Words& expected,Word native_result) {
    Words actual=before;
    Word result=0;
    bool check_result=true;
    if(mode.rfind("iter_",0)==0) {
        PointerIteratorModel i{before[0]}, rhs{other[0]};
        if(mode=="iter_null") { i=PointerIteratorModel::null();check_result=false; }
        else if(mode=="iter_ref_ctor") { i=PointerIteratorModel::from_reference(other[0]);check_result=false; }
        else if(mode=="iter_ptr_ctor") { i=PointerIteratorModel::from_pointer(arg);check_result=false; }
        else if(mode=="iter_base") {
            if(&i.base()!=&i.current)return false;
            result=obj;
        }
        else if(mode=="iter_deref")result=i.dereference_address();
        else if(mode=="iter_arrow")result=i.arrow_address();
        else if(mode=="iter_advance") {
            if(!stride||&i.advance(stride)!=&i)return false;
            result=obj;
        }
        else if(mode=="iter_retreat") {
            if(!stride||&i.retreat(stride)!=&i)return false;
            result=obj;
        }
        else if(mode=="iter_equal")result=i.equal(rhs);
        else if(mode=="iter_not_equal")result=i.not_equal(rhs);
        else return false;
        actual[0]=i.current;
    } else if(mode=="node_left"||mode=="node_right") {
        NodeLinksModel n{before[2],before[3]};
        result=mode=="node_left"?n.left_node():n.right_node();
    } else if(mode.rfind("tree_",0)==0) {
        TreeHeaderModel t{obj+8,static_cast<std::uint32_t>(before[1]),before[2],before[3],before[4],before[5]};
        if(mode=="tree_begin")result=t.begin_node();
        else if(mode=="tree_end")result=t.end_node();
        else if(mode=="tree_root")result=t.root_node();
        else if(mode=="tree_root_ref") {
            if(&t.root_reference()!=&t.root)return false;
            result=obj+16;
        }
        else if(mode=="tree_left_ref") {
            if(&t.leftmost_reference()!=&t.leftmost)return false;
            result=obj+24;
        }
        else if(mode=="tree_right_ref") {
            if(&t.rightmost_reference()!=&t.rightmost)return false;
            result=obj+32;
        }
        else if(mode=="tree_size")result=t.size();
        else if(mode=="tree_initialize"){t.initialize();check_result=false;}
        else return false;
        actual[1]=(before[1]&0xffffffff00000000ULL)|t.color;
        actual[2]=t.root;actual[3]=t.leftmost;actual[4]=t.rightmost;actual[5]=t.count;
    } else if(mode=="vector_size"||mode=="vector_capacity") {
        if(!stride||before[0]>before[1]||before[1]>before[2]||
           (before[1]-before[0])%stride||(before[2]-before[0])%stride)return false;
        VectorSpanModel v{before[0],before[1],before[2],stride};
        result=mode=="vector_size"?v.size():v.capacity();
    } else return false;
    return actual==expected&&(!check_result||result==native_result);
}
int smoke() {
    PointerIteratorModel a=PointerIteratorModel::from_pointer(100);
    auto b=PointerIteratorModel::from_reference(a.base());
    if(!a.equal(b)||&a.advance(24)!=&a||!a.not_equal(b)||a.arrow_address()!=124)return 1;
    if(&a.retreat(24)!=&a||a.dereference_address()!=100)return 1;
    TreeHeaderModel t{108,1,20,30,40,9};
    t.initialize();
    if(t.root||t.color||t.leftmost!=108||t.rightmost!=108||t.count!=9)return 1;
    t.root_reference()=44;
    if(t.begin_node()!=44||t.end_node()!=108||t.size()!=9)return 1;
    VectorSpanModel v{100,268,436,24};
    return v.size()!=7||v.capacity()!=14;
}
int main(int argc,char** argv) {
    if(argc==1)return smoke();
    if(argc!=2)return 1;
    try {
        std::ifstream f(argv[1]);
        std::string tag,mode;
        read(f,tag);
        if(tag!="gt403-container-fixtures-v1")throw std::runtime_error("invalid fixture schema");
        f>>std::hex;
        Word passed=0;
        std::set<std::pair<Word,Word>> seen;
        for(;;) {
            read(f,tag);
            if(tag=="end") {
                Word count=0;read(f,count);
                if(!passed||count!=passed||f>>tag)throw std::runtime_error("fixture count or trailing content mismatch");
                break;
            }
            if(tag!="case")throw std::runtime_error("invalid fixture tag");
            Word va=0,seed=0,stride=0,obj=0,arg=0,result=0;
            Words before{},other{},expected{};
            read(f,va);read(f,seed);read(f,mode);read(f,stride);read(f,obj);read(f,arg);
            if(seed>3||!seen.emplace(va,seed).second)throw std::runtime_error("duplicate native fixture");
            for(auto& x:before)read(f,x);
            for(auto& x:other)read(f,x);
            for(auto& x:expected)read(f,x);
            read(f,result);
            if(!semantic_case(mode,stride,obj,arg,before,other,expected,result)) {
                std::cerr<<"container semantic/native mismatch at "<<std::hex<<va<<" case "<<seed<<" mode "<<mode<<"\n";
                return 1;
            }
            ++passed;
        }
        std::cout<<std::dec<<passed<<" container semantic/native differential cases passed\n";
    } catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
}
