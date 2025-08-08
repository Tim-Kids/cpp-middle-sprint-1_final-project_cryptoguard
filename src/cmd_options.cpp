#include "cmd_options.h"

#include <stdexcept>

namespace CryptoGuard {

ProgramOptions::ProgramOptions() : desc_("Allowed options") {
    namespace po = boost::program_options;

    desc_.add_options()("help,h", "produce help message")(
        "input,i", po::value<std::string>(&inputFile_)->required(), "input file")(
        "output,o", po::value<std::string>(&outputFile_), "output file")(
        "password,p", po::value<std::string>(&password_), "password for cipher")(
        "command", po::value<std::string>()->required(), "command: encrypt|decrypt|checksum");
}

ProgramOptions::~ProgramOptions() = default;

void ProgramOptions::Parse(int argc, char *argv[]) {
    namespace po = boost::program_options;

    po::positional_options_description positional;
    positional.add("command", 1);

    po::variables_map vm;
    try {
        po::store(po::command_line_parser(argc, argv).options(desc_).positional(positional).run(), vm);

        if (vm.count("help")) {
            throw std::runtime_error("help requested");
        }

        po::notify(vm);
    } catch (const std::exception &e) {
        throw;
    }

    const std::string cmd = vm["command"].as<std::string>();
    auto it = commandMapping_.find(cmd);
    if (it == commandMapping_.end()) {
        throw std::runtime_error("Unsupported command: " + cmd);
    }
    command_ = it->second;
}

}  // namespace CryptoGuard
