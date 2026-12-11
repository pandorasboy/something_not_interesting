#pragma once

#include "music_preview.hpp"
#include <dirent.h>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>

namespace music_library {
constexpr size_t kMaxFile=12+168*4096+9;
constexpr size_t kMaxSongs=64;


inline bool importedName(const std::string& name,const std::string& extension=".gmsf") {
    if(name.size()<=extension.size() || name.find_first_of("/\\")!=std::string::npos ||
       name.find('\0')!=std::string::npos) return false;
    std::string suffix=name.substr(name.size()-extension.size());
    for(char& c:suffix) if(c>='A' && c<='Z') c+=32;
    return suffix==extension;
}

inline std::string path(const std::string& directory,const std::string& name) {
    return directory+"/"+name;
}

inline bool erase(const std::string& directory,const std::string& name,const std::string& extension=".gmsf") {
    if(directory.empty() || !importedName(name,extension)) return false;
    const auto file=path(directory,name);
    struct stat st{};
    return lstat(file.c_str(),&st)==0 && S_ISREG(st.st_mode) && unlink(file.c_str())==0;
}

// This is app-private imported-song storage. Bundled assets are outside it.
inline std::vector<std::string> list(const std::string& directory,const std::string& extension=".gmsf") {
    std::vector<std::string> names;
    DIR* dir=opendir(directory.c_str());
    if(!dir) return names;
    while(auto* ent=readdir(dir)) {
        if(!importedName(ent->d_name,extension)) continue;
        const auto file=path(directory,ent->d_name);
        struct stat st{};
        if(lstat(file.c_str(),&st)==0 && S_ISREG(st.st_mode))
            names.emplace_back(ent->d_name);
    }
    closedir(dir);
    std::sort(names.begin(),names.end());
    if(names.size()>kMaxSongs) names.resize(kMaxSongs);
    return names;
}

inline bool load(const std::string& directory,const std::string& name,
                 music_preview::Song& song,std::string& error) {
    if(directory.empty() || !importedName(name)) {error="Invalid imported song name";return false;}
    const auto file=path(directory,name);
    struct stat st{};
    if(lstat(file.c_str(),&st)!=0 || !S_ISREG(st.st_mode) ||
       st.st_size<12 || static_cast<size_t>(st.st_size)>kMaxFile) {
        error="Imported song is missing or has an invalid size";
        return false;
    }
    std::ifstream input(file,std::ios::binary);
    std::vector<uint8_t> bytes(static_cast<size_t>(st.st_size));
    if(!input.read(reinterpret_cast<char*>(bytes.data()),bytes.size())) {
        error="Could not read imported song";
        return false;
    }
    return music_preview::parse(bytes,song,error);
}
}
