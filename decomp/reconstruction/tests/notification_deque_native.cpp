#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>
#include <stdexcept>
using W=std::uint64_t;using V=std::vector<W>;
int main(int argc,char** argv){
 if(argc!=2)return 1;
 std::ifstream f(argv[1]);std::string line;std::getline(f,line);if(line!="gt403-notification-deque-v1")return 2;
 std::set<std::pair<W,W>> seen;std::set<W> roots;
 while(std::getline(f,line)){
  std::istringstream s(line);s>>std::hex;
  W root,seed,kind,n,sw,lo,hi,vp,ref,obj,map,sp;
  if(!(s>>root>>seed>>kind>>n>>sw>>lo>>hi>>vp>>ref>>obj>>map>>sp))return 3;
  const V addresses{0x1659340,0x1676d1c,0x162dc70,0x1689cc0,0x16aa714};
  if(seed>=32||kind>=5||root!=addresses.at(kind)||n!=4||sw!=13||lo>hi||hi>3*n||(kind<3&&hi==3*n)||(kind==4&&hi!=lo+1)||!vp||!ref)return 4;
  auto read=[&](W count){V a;for(W j=0;j<count;++j){W x;if(!(s>>x))throw std::runtime_error("short fixture");a.push_back(x);}return a;};
  V blocks=read(3),ctrl=read(6),counts=read(6),header=read(10),elems=read(3*n*sw);
  V order,events,elementAddresses;W decrements=0;
  auto add=[&](W a,W b){for(W j=a;j<b;++j)order.push_back(j);};
  if(kind>=3||lo/n==hi/n)add(lo,hi);else{add((lo/n+1)*n,(hi/n)*n);add(lo,(lo/n+1)*n);add((hi/n)*n,hi);}
  for(W j:order){
   auto p=j*sw;W elem=blocks.at(j/n)+(j%n)*104;elementAddresses.push_back(elem+8);
   for(W field:{11,9,8,7,6,4}){
    W& q=elems.at(p+field);
    if(q){auto it=std::find(ctrl.begin(),ctrl.end(),q);if(it==ctrl.end())return 5;auto& c=counts.at(static_cast<std::size_t>(it-ctrl.begin()));if(c<2)return 5;--c;++decrements;}
    q=0;
   }
   elems.at(p+1)=ref;
  }
  if(kind==2){for(W j=lo/n;j<=hi/n;++j)events.insert(events.end(),{1,obj,blocks.at(j),n});events.insert(events.end(),{3,sp-0x70-0x28,map,3});}
  V expected=header;expected.insert(expected.end(),elems.begin(),elems.end());expected.insert(expected.end(),counts.begin(),counts.end());
  expected.push_back(events.size()/4);expected.insert(expected.end(),events.begin(),events.end());
  expected.push_back(elementAddresses.size());expected.insert(expected.end(),elementAddresses.begin(),elementAddresses.end());expected.push_back(decrements);
  V actual;W x;while(s>>x)actual.push_back(x);
  if(actual!=expected||!seen.insert({root,seed}).second){std::cerr<<"mismatch "<<std::hex<<root<<" "<<seed<<"\n";return 7;}roots.insert(root);
 }
 if(roots.size()!=5||seen.size()!=160)return 8;
 std::cout<<"5 distinct roots, 160 native/compiled comparisons passed\n";
}
