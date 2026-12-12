#pragma once
#include "gt403/copy_loop_families.hpp"
namespace gt403::TrivialCopyForwardersModel {
using namespace CopyLoopFamiliesModel;
inline Result Copy(Bytes& bytes,U kind,bool back,U stride,U src,U dst,U n,U target){
 if(kind!=1||(stride!=1&&stride!=4&&stride!=8&&stride!=88)||n>4||src<Buffer||dst<Buffer||src-Buffer+n*stride>bytes.size()||dst-Buffer+n*stride>bytes.size())throw std::invalid_argument("fixture");
 Result r{back?dst:dst+n*stride,{}};
 if(n){r.events.push_back({target,dst,src,n*stride});Bytes snapshot(bytes.begin()+src-Buffer,bytes.begin()+src-Buffer+n*stride);std::copy(snapshot.begin(),snapshot.end(),bytes.begin()+dst-Buffer);}
 return r;
}
}
