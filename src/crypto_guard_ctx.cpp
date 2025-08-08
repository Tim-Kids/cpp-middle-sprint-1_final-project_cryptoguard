#include "crypto_guard_ctx.h"

#include <iostream>

namespace CryptoGuard {

void CryptoGuardCtx::EncryptFile(std::istream &inStream, std::ostream &outStream, std::string_view password) {
    (void)inStream;
    (void)outStream;
    (void)password;
}

void CryptoGuardCtx::DecryptFile(std::istream &inStream, std::ostream &outStream, std::string_view password) {
    (void)inStream;
    (void)outStream;
    (void)password;
}

std::string CryptoGuardCtx::CalculateChecksum(std::istream &inStream) {
    (void)inStream;
    return "NOT_IMPLEMENTED";
}

}  // namespace CryptoGuard
