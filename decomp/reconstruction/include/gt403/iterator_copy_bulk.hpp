#pragma once
#include "gt403/trivial_copy_forwarders.hpp"
namespace gt403::IteratorCopyBulkModel {
using namespace CopyLoopFamiliesModel;
// Value ABI of the bounded normal iterator is its original pointer.
// Both nontrivial assignment snapshots and trivial memmove are explicit
// conditional boundaries, not implementations of the element class.
inline Result Copy(Bytes& bytes,U kind,bool back,U stride,U src,U dst,U n,U target) {
    return kind ? TrivialCopyForwardersModel::Copy(bytes,kind,back,stride,src,dst,n,target)
                : CopyLoopFamiliesModel::Execute(bytes,kind,back,stride,src,dst,n,target);
}
}
