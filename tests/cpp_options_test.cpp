#include <gtest/gtest.h>

#include "cmd_options.h"
#include <boost/program_options.hpp>

namespace CryptoGuard {

std::vector<char*> createArgv(std::vector<std::string>&& args) {
    std::vector<char*> result(args.size());
    size_t i = 0;
    for(const auto& str: args) {
        result[i] = new char[str.length() + 1];
        std::strcpy(result[i], str.c_str());
        ++i;
    }
    return result;
};

void deleteArgv(std::vector<char*>& argv) {
    for(size_t i = 0; i < argv.size(); ++i) {
        delete[] argv[i];
        argv[i] = nullptr;
    }
}

struct MyProgramOptionsTest: public testing::Test {
    std::unique_ptr<ProgramOptions> po = nullptr;

    void SetUp() override {
        po = std::make_unique<ProgramOptions>();
    }
};

TEST_F(MyProgramOptionsTest, doInit) {
    ASSERT_EQ(po->GetInputFile(), "");
    ASSERT_EQ(po->GetOutputFile(), "");
    ASSERT_EQ(po->GetPassword(), "");

    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "--help"};
    auto argv                     = createArgv(std::move(args));

    // Тестирование команды help.
    std::stringstream ss;
    ss << "Usage: CryptoGuard [options]\n";
    ss << po->GetDescription() << '\n';

    ASSERT_EQ(po->Parse(static_cast<int>(args.size()), argv.data()), ss.str());
    ASSERT_NO_THROW(po->Parse(static_cast<int>(args.size()), argv.data()));
    deleteArgv(argv);
}

TEST_F(MyProgramOptionsTest, doThrowHelp) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "works"};
    auto argv                     = createArgv(std::move(args));

    // Ожидаем исключение std::invalid_argument, т.к. ожидали команду help.
    std::stringstream ss;
    ss << "Invalid argument. Expected '--help' command!";
    try {
        po->Parse(static_cast<int>(args.size()), argv.data());
    }
    catch(const std::invalid_argument& e) {
        ASSERT_EQ(e.what(), ss.str());
        deleteArgv(argv);
    }
}

TEST_F(MyProgramOptionsTest, doThrowWrongSingleArg) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "encrypt"};
    auto argv                     = createArgv(std::move(args));

    // Ожидаем исключение std::invalid_argument, т.к. ожидали команду checksum.
    std::stringstream ss;
    ss << "Invalid argument. Expected '--help' command!";
    try {
        po->Parse(static_cast<int>(args.size()), argv.data());
    }
    catch(const std::invalid_argument& e) {
        ASSERT_EQ(e.what(), ss.str());
        deleteArgv(argv);
    }
}

TEST_F(MyProgramOptionsTest, doThrowChecksum) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "checksum"};
    auto argv                     = createArgv(std::move(args));

    // Ожидаем исключение std::invalid_argument, т.к. ожидали только одну команду checksum.
    std::stringstream ss;
    ss << "Invalid usage. 'checksum` command is expected to have one single argument.\nUsage: CryptoGuard checksum "
          "<input_file>\n";
    try {
        po->Parse(static_cast<int>(args.size()), argv.data());
    }
    catch(const std::invalid_argument& e) {
        ASSERT_EQ(e.what(), ss.str());
        deleteArgv(argv);
    }
}

TEST_F(MyProgramOptionsTest, doNotThrowChecksum) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "checksum", "../tests/test_files/in.txt"};
    auto argv                     = createArgv(std::move(args));

    // Исключение не ожидаем, т.к. введена корректная команда.
    ASSERT_NO_THROW(po->Parse(static_cast<int>(args.size()), argv.data()));
}

TEST_F(MyProgramOptionsTest, doThrowObligatoryOptions) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "encrypt", "in.txt", "out.txt"};
    auto argv                     = createArgv(std::move(args));

    // Ожидаем исключение std::invalid_argument, т.к. не хватате аргумента 'password'.
    std::stringstream ss;
    ss << "Invalid usage. All obligatory options are expected to be used.\nUsage: CryptoGuard [options]\n";
    ss << po->GetDescription() << '\n';
    try {
        po->Parse(static_cast<int>(args.size()), argv.data());
    }
    catch(const std::invalid_argument& e) {
        ASSERT_EQ(e.what(), ss.str());
        deleteArgv(argv);
    }
}

TEST_F(MyProgramOptionsTest, inOutFileExist) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "encrypt", "../tests/test_files/in.txt", "../tests/test_files/out.txt",
                                     "12345"};
    auto argv                     = createArgv(std::move(args));
    // Не ожидаем исключение, т.к. указаны валидные пути к файлам.
    ASSERT_NO_THROW(po->Parse(static_cast<int>(args.size()), argv.data()));
    deleteArgv(argv);
}

TEST_F(MyProgramOptionsTest, doThrowInFileNotExist) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "encrypt", "in.txt", "../tests/test_files/out.txt", "12345"};
    auto argv                     = createArgv(std::move(args));
    // Ожидаем исключение std::invalid_argument, т.к. путь к input-файлу задан неверно.
    std::stringstream ss;
    ss << "File does not exist! User specified path to file: in.txt";
    try {
        po->Parse(static_cast<int>(args.size()), argv.data());
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
        deleteArgv(argv);
    }
}

TEST_F(MyProgramOptionsTest, doThrowOutFileNotExist) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "encrypt", "../tests/test_files/in.txt", "out.txt", "12345"};
    auto argv                     = createArgv(std::move(args));
    // Ожидаем исключение std::invalid_argument, т.к. путь к output-файлу задан неверно.
    std::stringstream ss;
    ss << "File does not exist! User specified path to file: out.txt";
    try {
        po->Parse(static_cast<int>(args.size()), argv.data());
    }
    catch(const std::runtime_error& e) {
        ASSERT_EQ(e.what(), ss.str());
        deleteArgv(argv);
    }
}

TEST_F(MyProgramOptionsTest, commandNotFound) {
    // Заготовка командной строки.
    std::vector<std::string> args = {"myapp", "make_coffee", "../tests/test_files/in.txt",
                                     "../tests/test_files/out.txt", "12345"};
    auto argv                     = createArgv(std::move(args));
    std::stringstream ss;
    ss << "Command not found.\n";
    ss << "Usage: CryptoGuard [options]\n";
    ss << po->GetDescription() << '\n';
    try {
        ASSERT_THROW(po->Parse(static_cast<int>(args.size()), argv.data()), std::invalid_argument);
    }
    catch(const std::invalid_argument& e) {
        ASSERT_EQ(e.what(), ss.str());
        deleteArgv(argv);
    }
}

}  // namespace CryptoGuard
