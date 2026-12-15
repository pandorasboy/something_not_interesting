#include "gt403/allocator_families.hpp"
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <array>
using namespace gt403::AllocatorFamiliesModel;
static const std::set<U> expected{0x142b988,0x1552c60,0x155bf40,0x155c04c,0x1662508,0x155bff4,0x1582884,0x1589780,0x1589088,0x1588980,0x15827bc,0x1582820,0x169a244,0x169a3f0,0x169a59c,0x169a748,0x164b33c,0x164bdb0,0x164c370,0x164c930};
struct Model {
 Bytes& dst;std::array<Bytes,3>& controls;U point;
 void bytes(unsigned d,const Bytes& s,unsigned o,unsigned n){
  for(unsigned k=0;k<n;++k)dst.at(d+k)=s.at(o+k);
 }
 void flag(unsigned d,const Bytes& s,unsigned o){
  if(Get(s,o,1)>1)throw std::invalid_argument("flag");
  bytes(d,s,o,1);
 }
 void retain(unsigned d,const Bytes& s,unsigned o,bool json=false){
  U p=Get(s,o);
  if(p){
   unsigned k;
   if(p==0xa00100&&!json)k=0;else if(p==0xb00100&&!json)k=1;else if(p==0xd00100&&json)k=2;else throw std::invalid_argument("typed control");
   U n=Get(controls[k],8,4);if(!n||n>=0x7fffffff)throw std::invalid_argument("count");Put(controls[k],8,n+1,4);
  }
  Put(dst,d,p);
 }
 void date(unsigned d,const Bytes& s,unsigned o){bytes(d,s,o,10);flag(d+10,s,o+10);}
 void vector(unsigned d,const Bytes& s,unsigned o){
  for(unsigned k=0;k<24;k+=8){if(Get(s,o+k))throw std::invalid_argument("nonempty vector");Put(dst,d+k,0);}
 }
 void json(unsigned d,const Bytes& s,unsigned o,bool optional){
  if(!point||Get(s,o)!=point)throw std::invalid_argument("vptr");
  Put(dst,d,point);Put(dst,d+8,0,4);retain(d+16,s,o+16,true);bytes(d+24,s,o+24,8);
  if(optional)flag(d+32,s,o+32);
 }
 void required(unsigned d,const Bytes& s,unsigned o){flag(d,s,o);vector(d+8,s,o+8);}
 void record(U va,unsigned d,const Bytes& s,unsigned o){
  auto str=[&](unsigned x){retain(d+x,s,o+x);};
  auto dt=[&](unsigned x){date(d+x,s,o+x);};
  auto vec=[&](unsigned x){vector(d+x,s,o+x);};
  auto fl=[&](unsigned x){flag(d+x,s,o+x);};
  auto u32=[&](unsigned x){bytes(d+x,s,o+x,4);};
  auto js=[&](unsigned x){json(d+x,s,o+x,true);};
  switch(va){
   case 0x142b988:json(d,s,o,false);return;
   case 0x1552c60:json(d,s,o,true);return;
   case 0x15827bc:case 0x1582820:required(d,s,o);return;
   case 0x155bf40:str(8);dt(16);dt(28);js(40);dt(80);return;
   default:break;
  }
  str(8);str(16);str(24);
  switch(va){
   case 0x1582884:
    dt(32);dt(44);fl(56);vec(64);vec(88);str(120);required(d+128,s,o+128);required(d+160,s,o+160);vec(192);js(216);vec(256);break;
   case 0x1589780:
    dt(32);dt(44);fl(56);vec(64);vec(88);str(120);vec(128);vec(152);js(176);vec(216);break;
   case 0x1589088:
    u32(32);u32(36);dt(40);dt(52);fl(64);vec(72);vec(96);str(128);vec(136);js(160);vec(200);break;
   case 0x1588980:
    u32(32);dt(36);dt(48);fl(60);vec(64);vec(88);str(120);vec(128);js(152);vec(192);break;
   default:throw std::invalid_argument("record");
  }
 }
 void construct(U va,const Bytes& s,const Bytes& t){
  U member=0;bool arg=false;
  switch(va){
   case 0x155bff4:arg=true;[[fallthrough]];
   case 0x155c04c:case 0x1662508:member=0x155bf40;break;
   case 0x164b33c:arg=true;[[fallthrough]];
   case 0x169a244:member=0x1582884;break;
   case 0x164bdb0:arg=true;[[fallthrough]];
   case 0x169a3f0:member=0x1589780;break;
   case 0x164c370:arg=true;[[fallthrough]];
   case 0x169a59c:member=0x1589088;break;
   case 0x164c930:arg=true;[[fallthrough]];
   case 0x169a748:member=0x1588980;break;
   default:break;
  }
  if(member){retain(0,s,0);record(member,8,arg?t:s,arg?0:8);}else record(va,0,s,0);
 }
};
int main(int argc,char** argv){
 if(argc!=2)return 2;
 std::ifstream f(argv[1]);std::string magic;
 if(!std::getline(f,magic)||magic!="gt403-progression-copy-v1")return 2;
 std::set<std::pair<U,U>> seen;std::set<U> roots;U va,seed,point;f>>std::hex;
 while(f>>va>>seed>>point){
  if(seed>=32||!expected.count(va)||!seen.emplace(va,seed).second)return 3;
  roots.insert(va);Bytes dst(320),src(320),src2(320),want(320),ws(320),ws2(320);
  std::array<Bytes,3> c{Bytes(32),Bytes(32),Bytes(32)},wc{Bytes(32),Bytes(32),Bytes(32)};
  for(auto p:{&dst,&src,&src2,&c[0],&c[1],&c[2],&want,&ws,&ws2,&wc[0],&wc[1],&wc[2]})
   for(auto& x:*p)if(!(f>>x)||x>255)return 3;
  Model{dst,c,point}.construct(va,src,src2);
  if(dst!=want||src!=ws||src2!=ws2||c!=wc){std::cerr<<"constructor mismatch "<<va<<" "<<seed<<"\n";return 1;}
 }
 if(!f.eof()||roots!=expected||seen.size()!=640)return 3;
 std::cout<<"20 distinct roots, 640 native/compiled comparisons passed\n";
}
