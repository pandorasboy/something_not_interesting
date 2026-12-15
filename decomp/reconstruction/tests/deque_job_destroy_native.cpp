#include "gt403/deque_job_destroy.hpp"
#include <fstream>
#include <iostream>
#include <sstream>
#include <set>
#include <string>
int main(int argc,char** argv) {
    if (argc!=3) return 1;
    const unsigned lane=static_cast<unsigned>(std::stoul(argv[2]));
    if (lane>1) return 2;
    std::ifstream f(argv[1]); std::string line;
    if (!std::getline(f,line) || line!="gt403-deque-job-destroy-v1") return 3;
    const std::array<std::array<std::uint64_t,2>,2> roots={{{0x1568258,0x15be934},{0x156830c,0x15beae4}}};
    std::set<std::pair<std::uint64_t,std::uint64_t>> seen;
    while (std::getline(f,line)) {
        std::istringstream s(line); s>>std::hex;
        std::uint64_t root,seed,l,n,lo,hi;
        if (!(s>>root>>seed>>l>>n>>lo>>hi) || l!=lane || n!=64/(lane+1) || seed>=32 ||
            (root!=roots[lane][0] && root!=roots[lane][1]) || !seen.emplace(root,seed).second) return 4;
        std::array<std::uint64_t,3> controls{},counts{};
        for (auto& x:controls) if (!(s>>x)) return 5;
        for (auto& x:counts) if (!(s>>x)) return 5;
        std::vector<gt403::JobDequeDestroyModel::Element> elements(3*n);
        for (auto& e:elements) if (!(s>>e.key>>e.pointer)) return 6;
        gt403::JobDequeDestroyModel::Destroy(elements,lo,hi,controls,counts);
        for (const auto& e:elements) {
            std::uint64_t key,ptr;
            if (!(s>>key>>ptr) || key!=e.key || ptr!=e.pointer) return 7;
        }
        for (auto x:counts) { std::uint64_t y; if (!(s>>y) || x!=y) return 8; }
        std::string extra; if (s>>extra) return 9;
    }
    if (seen.size()!=64) return 10;
    std::cout<<"2 distinct roots, 64 native/compiled comparisons passed\n";
}
