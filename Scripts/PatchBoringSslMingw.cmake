# MinGW winpthreads can return EINVAL when two threads first use a statically
# initialized rwlock. BoringSSL aborts on that error, including during the
# first concurrent TLS handshakes with an RSA key. Keep its pthread once/TLS
# implementation, but use the native Windows lock already used by BoringSSL's
# Windows backend. The pinned source is checked before it is patched.
function(PrismPatchBoringSslMingw SourceDir)
    if(NOT MINGW)
        return()
    endif()

    set(HeaderPath "${SourceDir}/crypto/internal.h")
    set(ThreadPath "${SourceDir}/crypto/thread_pthread.cc")
    file(READ "${HeaderPath}" Header)
    file(READ "${ThreadPath}" Thread)

    set(OldInclude [=[#if defined(OPENSSL_WINDOWS_THREADS)
#include <windows.h>
#endif]=])
    set(NewInclude [=[#if defined(OPENSSL_WINDOWS_THREADS) || \
    (defined(OPENSSL_PTHREADS) && defined(__MINGW32__))
#include <windows.h>
#endif]=])
    set(OldMember [=[#elif defined(OPENSSL_WINDOWS_THREADS)
  SRWLOCK lock_ = SRWLOCK_INIT;
#elif defined(OPENSSL_PTHREADS)]=])
    set(NewMember [=[#elif defined(OPENSSL_WINDOWS_THREADS) || \
    (defined(OPENSSL_PTHREADS) && defined(__MINGW32__))
  // PRISM_MINGW_SRWLOCK: avoid winpthreads static rwlock initialization.
  SRWLOCK lock_ = SRWLOCK_INIT;
#elif defined(OPENSSL_PTHREADS)]=])
    set(OldMethods [=[void StaticMutex::LockRead() { BSSL_CHECK(pthread_rwlock_rdlock(&lock_) == 0); }

void StaticMutex::UnlockRead() {
  BSSL_CHECK(pthread_rwlock_unlock(&lock_) == 0);
}

void StaticMutex::LockWrite() {
  BSSL_CHECK(pthread_rwlock_wrlock(&lock_) == 0);
}

void StaticMutex::UnlockWrite() {
  BSSL_CHECK(pthread_rwlock_unlock(&lock_) == 0);
}

Mutex::~Mutex() { pthread_rwlock_destroy(&lock_); }]=])
    set(NewMethods [=[// PRISM_MINGW_SRWLOCK: keep pthread once and thread-local storage unchanged.
#if defined(__MINGW32__)
void StaticMutex::LockRead() { AcquireSRWLockShared(&lock_); }
void StaticMutex::UnlockRead() { ReleaseSRWLockShared(&lock_); }
void StaticMutex::LockWrite() { AcquireSRWLockExclusive(&lock_); }
void StaticMutex::UnlockWrite() { ReleaseSRWLockExclusive(&lock_); }
Mutex::~Mutex() {}
#else
void StaticMutex::LockRead() { BSSL_CHECK(pthread_rwlock_rdlock(&lock_) == 0); }

void StaticMutex::UnlockRead() {
  BSSL_CHECK(pthread_rwlock_unlock(&lock_) == 0);
}

void StaticMutex::LockWrite() {
  BSSL_CHECK(pthread_rwlock_wrlock(&lock_) == 0);
}

void StaticMutex::UnlockWrite() {
  BSSL_CHECK(pthread_rwlock_unlock(&lock_) == 0);
}

Mutex::~Mutex() { pthread_rwlock_destroy(&lock_); }
#endif]=])

    set(PatchedBlocks)
    set(MissingPatchedBlocks)
    foreach(Pattern IN ITEMS NewInclude NewMember NewMethods)
        if(Pattern STREQUAL "NewMethods")
            set(Input "${Thread}")
        else()
            set(Input "${Header}")
        endif()
        string(FIND "${Input}" "${${Pattern}}" Position)
        if(Position EQUAL -1)
            list(APPEND MissingPatchedBlocks "${Pattern}")
        else()
            list(APPEND PatchedBlocks "${Pattern}")
        endif()
    endforeach()
    list(LENGTH PatchedBlocks PatchedBlockCount)
    if(PatchedBlockCount EQUAL 3)
        return()
    endif()

    string(FIND "${Header}" "PRISM_MINGW_SRWLOCK" HeaderMarker)
    string(FIND "${Thread}" "PRISM_MINGW_SRWLOCK" ThreadMarker)
    if(PatchedBlockCount GREATER 0 OR NOT HeaderMarker EQUAL -1 OR NOT ThreadMarker EQUAL -1)
        message(FATAL_ERROR
            "BoringSSL MinGW mutex patch is partially applied or mixed. Expected all three complete "
            "patched blocks, but found [${PatchedBlocks}] and missed [${MissingPatchedBlocks}]. "
            "PRISM_MINGW_SRWLOCK positions: header=${HeaderMarker}, thread=${ThreadMarker} (-1 is absent).")
    endif()

    foreach(Pattern IN ITEMS OldInclude OldMember)
        string(FIND "${Header}" "${${Pattern}}" Position)
        if(Position EQUAL -1)
            message(FATAL_ERROR "Unexpected BoringSSL header: missing ${Pattern}")
        endif()
    endforeach()
    string(FIND "${Thread}" "${OldMethods}" Position)
    if(Position EQUAL -1)
        message(FATAL_ERROR "Unexpected BoringSSL pthread mutex implementation")
    endif()
    string(REPLACE "${OldInclude}" "${NewInclude}" Header "${Header}")
    string(REPLACE "${OldMember}" "${NewMember}" Header "${Header}")
    string(REPLACE "${OldMethods}" "${NewMethods}" Thread "${Thread}")
    file(WRITE "${HeaderPath}" "${Header}")
    file(WRITE "${ThreadPath}" "${Thread}")
endfunction()
