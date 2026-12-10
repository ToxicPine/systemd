/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include <unistd.h>

#include "alloc-util.h"
#include "efi.h"
#include "fd-util.h"
#include "iovec-util.h"
#include "memfd-util.h"
#include "memory-util.h"
#include "pe-binary.h"
#include "pe-test-util.h"
#include "pe-writer.h"
#include "string-util.h"
#include "tests.h"

#if HAVE_OPENSSL
#  include "authenticode.h"
#  include "crypto-util.h"
#endif

#define FILE_ALIGNMENT 0x200U
#define SECTION_ALIGNMENT 0x1000U
#define DATA_ALIGNMENT 0x1000U
#define STUB_SIZE 0x800U
#define STUB_DLL_CHARACTERISTICS UINT16_C(0x0160)

static const char stub_sbat[] = "sbat,1,stub\n";

/* Builds a PE32+ image with a .text section and a .sbat section, laid out like a systemd-stub built by
 * elf2efi. 'size' bytes are allocated, so callers can append data after the sections. */
static uint8_t* build_stub(size_t size, uint32_t size_of_headers) {
        ASSERT_GE(size, (size_t) STUB_SIZE);

        uint8_t *stub = ASSERT_NOT_NULL(new0(uint8_t, size));

        PeHeader *h = pe_test_init_headers(stub, size, /* n_sections= */ 2);
        h->optional.SizeOfInitializedData = htole32(0x400);
        h->optional.SectionAlignment = htole32(SECTION_ALIGNMENT);
        h->optional.FileAlignment = htole32(FILE_ALIGNMENT);
        h->optional.SizeOfImage = htole32(0x3000);
        h->optional.SizeOfHeaders = htole32(size_of_headers);
        h->optional.CheckSum = htole32(0x1234);
        h->optional.DllCharacteristics = htole16(STUB_DLL_CHARACTERISTICS);

        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER*) (stub + PE_TEST_SECTION_TABLE_OFFSET);
        s[0] = (IMAGE_SECTION_HEADER) {
                .Name = ".text",
                .VirtualSize = htole32(0x180),
                .VirtualAddress = htole32(0x1000),
                .SizeOfRawData = htole32(0x200),
                .PointerToRawData = htole32(0x400),
                .Characteristics = htole32(IMAGE_SCN_CNT_CODE|IMAGE_SCN_MEM_READ),
        };
        s[1] = (IMAGE_SECTION_HEADER) {
                .Name = ".sbat",
                .VirtualSize = htole32(strlen(stub_sbat)),
                .VirtualAddress = htole32(0x2000),
                .SizeOfRawData = htole32(0x200),
                .PointerToRawData = htole32(0x600),
                .Characteristics = htole32(IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ),
        };

        memset(stub + 0x400, 0xcc, 0x180);
        memcpy(stub + 0x600, stub_sbat, strlen(stub_sbat));

        return stub;
}

static void assert_section_data(
                int fd,
                const PeHeader *pe_header,
                const IMAGE_SECTION_HEADER *sections,
                const char *name,
                const void *data,
                size_t size) {

        _cleanup_free_ void *contents = NULL;
        size_t contents_size;

        ASSERT_OK(pe_read_section_data_by_name(fd, pe_header, sections, name, SIZE_MAX, &contents, &contents_size));
        ASSERT_MEMEQ_NN(contents, contents_size, data, size);
}

static void assert_zero(int fd, uint64_t offset, size_t size) {
        _cleanup_free_ uint8_t *buf = ASSERT_NOT_NULL(new(uint8_t, size));

        ASSERT_OK_EQ_ERRNO(pread(fd, buf, size, offset), (ssize_t) size);
        ASSERT_MEMEQ_ZERO(buf, size);
}

TEST(add_sections) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        static const char cmdline[] = "console=ttyS0";
        _cleanup_close_ int cmdline_fd = ASSERT_OK(memfd_new_and_seal_string("cmdline", cmdline));
        PeWriterSection *s;
        ASSERT_OK(pe_writer_add_section(w, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, cmdline_fd, /* offset= */ 0, strlen(cmdline)));

        /* The kernel is larger than a page, so the section after it starts two pages later. */
        size_t linux_size = 0x1234;
        _cleanup_free_ uint8_t *linux_data = ASSERT_NOT_NULL(new(uint8_t, linux_size + 16));
        for (size_t i = 0; i < linux_size + 16; i++)
                linux_data[i] = i & 0xff;
        _cleanup_close_ int linux_fd = ASSERT_OK(memfd_new_and_seal("linux", linux_data, linux_size + 16));

        ASSERT_OK(pe_writer_add_section(w, ".linux", IMAGE_SCN_CNT_CODE|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, linux_fd, 16, linux_size));

        /* The section contains the data of two files. */
        _cleanup_close_ int initrd1_fd = ASSERT_OK(memfd_new_and_seal_string("initrd1", "abcde")),
                            initrd2_fd = ASSERT_OK(memfd_new_and_seal_string("initrd2", "fgh"));
        ASSERT_OK(pe_writer_add_section(w, ".initrd", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, initrd1_fd, /* offset= */ 0, 5));
        ASSERT_OK(pe_writer_section_append_fd(s, initrd2_fd, /* offset= */ 0, 3));

        /* Empty ranges add nothing. */
        ASSERT_OK(pe_writer_section_append_fd(s, linux_fd, /* offset= */ 0, /* size= */ 0));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, &sections));

        ASSERT_EQ(le16toh(pe_header->pe.NumberOfSections), 5U);
        ASSERT_EQ(le32toh(pe_header->optional.CheckSum), 0U);
        ASSERT_EQ(le32toh(pe_header->optional.SizeOfHeaders), 0x400U);
        ASSERT_EQ(le16toh(pe_header->optional.DllCharacteristics), STUB_DLL_CHARACTERISTICS);
        ASSERT_EQ(le32toh(pe_header->optional.SizeOfInitializedData), 0x400U + strlen(cmdline) + linux_size + 8U);

        const IMAGE_SECTION_HEADER *cmdline_section = pe_header_find_section(pe_header, sections, ".cmdline");
        ASSERT_NOT_NULL(cmdline_section);
        ASSERT_EQ(le32toh(cmdline_section->VirtualAddress), 0x3000U);
        ASSERT_EQ(le32toh(cmdline_section->VirtualSize), strlen(cmdline));
        ASSERT_EQ(le32toh(cmdline_section->PointerToRawData), STUB_SIZE);
        ASSERT_EQ(le32toh(cmdline_section->SizeOfRawData), FILE_ALIGNMENT);
        ASSERT_EQ(le32toh(cmdline_section->Characteristics), IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ);

        const IMAGE_SECTION_HEADER *linux_section = pe_header_find_section(pe_header, sections, ".linux");
        ASSERT_NOT_NULL(linux_section);
        ASSERT_EQ(le32toh(linux_section->VirtualAddress), 0x4000U);
        ASSERT_EQ(le32toh(linux_section->PointerToRawData), STUB_SIZE + FILE_ALIGNMENT);
        ASSERT_EQ(le32toh(linux_section->SizeOfRawData), ALIGN_TO(linux_size, FILE_ALIGNMENT));
        ASSERT_EQ(le32toh(linux_section->Characteristics), IMAGE_SCN_CNT_CODE|IMAGE_SCN_MEM_READ);

        const IMAGE_SECTION_HEADER *initrd_section = pe_header_find_section(pe_header, sections, ".initrd");
        ASSERT_NOT_NULL(initrd_section);
        ASSERT_EQ(le32toh(initrd_section->VirtualAddress), 0x6000U);
        ASSERT_EQ(le32toh(pe_header->optional.SizeOfImage), 0x7000U);

        assert_section_data(out, pe_header, sections, ".text", (const uint8_t[0x180]) { [0 ... 0x17f] = 0xcc }, 0x180);
        assert_section_data(out, pe_header, sections, ".sbat", stub_sbat, strlen(stub_sbat));
        assert_section_data(out, pe_header, sections, ".cmdline", cmdline, strlen(cmdline));
        assert_section_data(out, pe_header, sections, ".linux", linux_data + 16, linux_size);
        assert_section_data(out, pe_header, sections, ".initrd", "abcdefgh", 8);

        uint64_t end = le32toh(initrd_section->PointerToRawData) + le32toh(initrd_section->SizeOfRawData);
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) end);
        assert_zero(out, le32toh(initrd_section->PointerToRawData) + 8, FILE_ALIGNMENT - 8);

        /* Writing twice gives the same result, even if the output file contains data already. The padding
         * must not contain the old data. */
        _cleanup_close_ int out2 = ASSERT_OK(memfd_new("output"));
        _cleanup_free_ uint8_t *old = ASSERT_NOT_NULL(new(uint8_t, end));
        memset(old, 0xff, end);
        ASSERT_OK_EQ_ERRNO(pwrite(out2, old, end, 0), (ssize_t) end);
        ASSERT_OK(pe_writer_write(w, out2));
        ASSERT_OK_EQ_ERRNO(lseek(out2, 0, SEEK_END), (off_t) end);
        _cleanup_free_ uint8_t *first = ASSERT_NOT_NULL(new(uint8_t, end));
        _cleanup_free_ uint8_t *second = ASSERT_NOT_NULL(new(uint8_t, end));
        ASSERT_OK_EQ_ERRNO(pread(out, first, end, 0), (ssize_t) end);
        ASSERT_OK_EQ_ERRNO(pread(out2, second, end, 0), (ssize_t) end);
        ASSERT_MEMEQ(first, second, end);
}

static void write_aligned(const uint8_t *stub, size_t size, PeHeader **ret_pe_header, IMAGE_SECTION_HEADER **ret_sections) {
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, size));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, PE_WRITER_ALIGN_DATA, &w));

        _cleanup_close_ int cmdline_fd = ASSERT_OK(memfd_new_and_seal_string("cmdline", "quiet"));
        PeWriterSection *ws;
        ASSERT_OK(pe_writer_add_section(w, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &ws));
        ASSERT_OK(pe_writer_section_append_fd(ws, cmdline_fd, /* offset= */ 0, 5));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));
        ASSERT_OK(pe_load_headers_and_sections(out, ret_pe_header, ret_sections));
        assert_section_data(out, *ret_pe_header, *ret_sections, ".cmdline", "quiet", 5);
}

TEST(align_data) {
        /* With PE_WRITER_ALIGN_DATA, the data of each new section starts at a multiple of the data
         * alignment. The stub and the raw sizes stay unchanged, and the space in front of each new section
         * contains zeroes. A second writer that reads the output keeps the offsets of the aligned sections
         * and adds its section after them. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, PE_WRITER_ALIGN_DATA, &w));

        _cleanup_close_ int cmdline_fd = ASSERT_OK(memfd_new_and_seal_string("cmdline", "quiet")),
                            linux_fd = ASSERT_OK(memfd_new_and_seal_string("linux", "kernel"));
        PeWriterSection *s;
        ASSERT_OK(pe_writer_add_section(w, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, cmdline_fd, /* offset= */ 0, 5));
        ASSERT_OK(pe_writer_add_section(w, ".linux", IMAGE_SCN_CNT_CODE|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, linux_fd, /* offset= */ 0, 6));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, &sections));
        ASSERT_EQ(le32toh(pe_header->optional.FileAlignment), FILE_ALIGNMENT);
        ASSERT_EQ(le32toh(pe_header->optional.SizeOfHeaders), 0x400U);
        ASSERT_EQ(le32toh(sections[0].PointerToRawData), 0x400U);
        ASSERT_EQ(le32toh(sections[0].SizeOfRawData), 0x200U);
        ASSERT_EQ(le32toh(sections[1].PointerToRawData), 0x600U);
        ASSERT_EQ(le32toh(sections[1].SizeOfRawData), 0x200U);
        ASSERT_EQ(le32toh(sections[2].PointerToRawData), DATA_ALIGNMENT);
        ASSERT_EQ(le32toh(sections[2].SizeOfRawData), FILE_ALIGNMENT);
        ASSERT_EQ(le32toh(sections[3].PointerToRawData), 2 * DATA_ALIGNMENT);
        ASSERT_EQ(le32toh(sections[3].SizeOfRawData), FILE_ALIGNMENT);

        assert_section_data(out, pe_header, sections, ".sbat", stub_sbat, strlen(stub_sbat));
        assert_section_data(out, pe_header, sections, ".cmdline", "quiet", 5);
        assert_section_data(out, pe_header, sections, ".linux", "kernel", 6);
        assert_zero(out, STUB_SIZE, DATA_ALIGNMENT - STUB_SIZE);
        assert_zero(out, DATA_ALIGNMENT + 5, DATA_ALIGNMENT - 5);
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) (2 * DATA_ALIGNMENT + FILE_ALIGNMENT));

        /* A second writer without the flag adds .pcrsig to the output, like ukify --join-pcrsig does. */
        _cleanup_(pe_writer_freep) PeWriter *w2 = NULL;
        ASSERT_OK(pe_writer_new(out, /* flags= */ 0, &w2));
        _cleanup_close_ int pcrsig_fd = ASSERT_OK(memfd_new_and_seal_string("pcrsig", "signature"));
        ASSERT_OK(pe_writer_add_section(w2, ".pcrsig", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, pcrsig_fd, /* offset= */ 0, 9));

        _cleanup_close_ int out2 = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w2, out2));

        _cleanup_free_ PeHeader *pe_header2 = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections2 = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out2, &pe_header2, &sections2));
        ASSERT_EQ(le32toh(sections2[2].PointerToRawData), DATA_ALIGNMENT);
        ASSERT_EQ(le32toh(sections2[3].PointerToRawData), 2 * DATA_ALIGNMENT);
        ASSERT_EQ(le32toh(sections2[4].PointerToRawData), 2 * DATA_ALIGNMENT + FILE_ALIGNMENT);
        assert_section_data(out2, pe_header2, sections2, ".cmdline", "quiet", 5);
        assert_section_data(out2, pe_header2, sections2, ".linux", "kernel", 6);
        assert_section_data(out2, pe_header2, sections2, ".pcrsig", "signature", 9);
}

TEST(align_data_small_section_alignment) {
        /* The section alignment of the stub is smaller than the data alignment. The PE format then requires
         * file offsets that match the virtual addresses, so the data of new sections stays at multiples of
         * the file alignment. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        PeHeader *h = (PeHeader*) (stub + PE_TEST_PE_OFFSET);
        h->optional.SectionAlignment = htole32(FILE_ALIGNMENT);

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        write_aligned(stub, STUB_SIZE, &pe_header, &sections);
        ASSERT_EQ(le32toh(sections[2].PointerToRawData), STUB_SIZE);
}

TEST(align_data_larger_file_alignment) {
        /* The file alignment of the stub is larger than the data alignment. The data of new sections starts
         * at multiples of the file alignment. */
        size_t size = 0x6000;
        _cleanup_free_ uint8_t *stub = build_stub(size, 0x400);
        PeHeader *h = (PeHeader*) (stub + PE_TEST_PE_OFFSET);
        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER*) (stub + PE_TEST_SECTION_TABLE_OFFSET);
        h->optional.FileAlignment = h->optional.SectionAlignment = htole32(0x2000);
        memmove(stub + 0x4000, stub + 0x600, 0x200);
        memmove(stub + 0x2000, stub + 0x400, 0x200);
        memset(stub + 0x400, 0, 0x400);
        s[0].VirtualAddress = s[0].PointerToRawData = htole32(0x2000);
        s[1].VirtualAddress = s[1].PointerToRawData = htole32(0x4000);
        s[0].SizeOfRawData = s[1].SizeOfRawData = htole32(0x2000);

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        write_aligned(stub, size, &pe_header, &sections);
        ASSERT_EQ(le32toh(pe_header->optional.FileAlignment), 0x2000U);
        ASSERT_EQ(le32toh(sections[2].PointerToRawData), 0x6000U);
        ASSERT_EQ(le32toh(sections[2].SizeOfRawData), 0x2000U);
}

TEST(find_and_replace_section) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));
        size_t index;

        ASSERT_OK(pe_writer_find_section(w, ".text", /* start= */ 0, &index));
        ASSERT_EQ(index, 0U);
        ASSERT_ERROR(pe_writer_find_section(w, ".text", 1, &index), ENXIO);
        ASSERT_OK(pe_writer_find_section(w, ".sbat", 1, &index));
        ASSERT_EQ(index, 1U);
        ASSERT_OK(pe_writer_find_section(w, ".sbat", /* start= */ 0, &index));
        ASSERT_EQ(index, 1U);
        ASSERT_ERROR(pe_writer_find_section(w, ".sbat", 2, &index), ENXIO);
        ASSERT_ERROR(pe_writer_find_section(w, ".linux", /* start= */ 0, &index), ENXIO);

        _cleanup_free_ char *too_large = ASSERT_NOT_NULL(strrep("x", FILE_ALIGNMENT + 1));
        ASSERT_ERROR(pe_writer_replace_section(w, index, &IOVEC_MAKE_STRING(too_large)), ENOSPC);

        static const char sbat[] = "sbat,1,stub\nlinux,1,kernel\n";
        ASSERT_OK(pe_writer_replace_section(w, index, &IOVEC_MAKE_STRING(sbat)));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, &sections));

        ASSERT_EQ(le16toh(pe_header->pe.NumberOfSections), 2U);
        assert_section_data(out, pe_header, sections, ".sbat", sbat, strlen(sbat));
        assert_zero(out, 0x600 + strlen(sbat), FILE_ALIGNMENT - strlen(sbat));
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) STUB_SIZE);
}

TEST(replace_section_memory_overlap) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER*) (stub + PE_TEST_SECTION_TABLE_OFFSET);

        /* Map .sbat 0x100 bytes after .text. .text has 0x200 bytes of raw data, but growing it beyond 0x100
         * bytes maps it over .sbat. */
        s[0].VirtualSize = htole32(0x80);
        s[1].VirtualAddress = htole32(0x1100);

        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        ASSERT_OK(pe_writer_replace_section(w, /* index= */ 0, &IOVEC_MAKE((uint8_t[0x100]) {}, 0x100)));
        ASSERT_ERROR(pe_writer_replace_section(w, /* index= */ 0, &IOVEC_MAKE((uint8_t[0x101]) {}, 0x101)), ENOSPC);
}

TEST(header_space) {
        /* SizeOfHeaders ends right after the section table. Rounding it up to the file alignment adds room
         * for more section headers. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, PE_TEST_SECTION_TABLE_OFFSET + 2 * sizeof(IMAGE_SECTION_HEADER));
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        size_t free_slots = (FILE_ALIGNMENT - PE_TEST_SECTION_TABLE_OFFSET) / sizeof(IMAGE_SECTION_HEADER) - 2;
        ASSERT_GT(free_slots, 0U);
        for (size_t i = 0; i < free_slots; i++)
                ASSERT_OK(pe_writer_add_section(w, ".data", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, /* ret= */ NULL));

        /* pe_writer_add_section() refuses a section that does not fit in the headers. The sections that
         * were added before are still written. */
        ASSERT_ERROR(pe_writer_add_section(w, ".data", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, /* ret= */ NULL), E2BIG);

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, &sections));
        ASSERT_EQ(le16toh(pe_header->pe.NumberOfSections), 2 + free_slots);
        ASSERT_EQ(le32toh(pe_header->optional.SizeOfHeaders), FILE_ALIGNMENT);
}

TEST(header_space_not_empty) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        stub[PE_TEST_SECTION_TABLE_OFFSET + 2 * sizeof(IMAGE_SECTION_HEADER)] = 'x';

        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));
        ASSERT_ERROR(pe_writer_add_section(w, ".data", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, /* ret= */ NULL), EOPNOTSUPP);
}

TEST(section_names) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        ASSERT_ERROR(pe_writer_add_section(w, ".12345678", /* characteristics= */ 0, /* ret= */ NULL), EINVAL);
        ASSERT_ERROR(pe_writer_add_section(w, "", /* characteristics= */ 0, /* ret= */ NULL), EINVAL);
        ASSERT_ERROR(pe_writer_add_section(w, ".a\tb", /* characteristics= */ 0, /* ret= */ NULL), EINVAL);
        ASSERT_ERROR(pe_writer_add_section(w, ".\xc3\xa4", /* characteristics= */ 0, /* ret= */ NULL), EINVAL);
        ASSERT_OK(pe_writer_add_section(w, ".1234567", /* characteristics= */ 0, /* ret= */ NULL));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, &sections));
        ASSERT_NOT_NULL(pe_header_find_section(pe_header, sections, ".1234567"));
}

TEST(append_fd_out_of_range) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));
        PeWriterSection *s;

        ASSERT_OK(pe_writer_add_section(w, ".linux", /* characteristics= */ 0, &s));
        ASSERT_ERROR(pe_writer_section_append_fd(s, fd, STUB_SIZE - 1, 2), ERANGE);
        ASSERT_ERROR(pe_writer_section_append_fd(s, fd, UINT64_MAX, 2), ERANGE);
        ASSERT_OK(pe_writer_section_append_fd(s, fd, STUB_SIZE - 1, 1));
}

TEST(dll_characteristics) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        pe_writer_clear_dll_characteristics(w, IMAGE_DLLCHARACTERISTICS_NX_COMPAT);

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));

        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, /* ret_sections= */ NULL));
        ASSERT_EQ(le16toh(pe_header->optional.DllCharacteristics),
                  (uint16_t) (STUB_DLL_CHARACTERISTICS & ~IMAGE_DLLCHARACTERISTICS_NX_COMPAT));
}

TEST(misaligned_section) {
        /* Stripping a stub after linking leaves section data that isn't aligned to the file alignment. Here,
         * the .sbat data starts 8 bytes after the file alignment and its raw size is half of it. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER*) (stub + PE_TEST_SECTION_TABLE_OFFSET);
        memmove(stub + 0x608, stub + 0x600, 0x100);
        memset(stub + 0x600, 0xaa, 8);
        s[1].PointerToRawData = htole32(0x608);
        s[1].SizeOfRawData = htole32(0x100);

        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));

        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, &sections));
        ASSERT_EQ(le32toh(sections[0].PointerToRawData), 0x400U);
        ASSERT_EQ(le32toh(sections[0].SizeOfRawData), 0x200U);
        ASSERT_EQ(le32toh(sections[1].PointerToRawData), 0x800U);
        ASSERT_EQ(le32toh(sections[1].SizeOfRawData), 0x200U);
        assert_section_data(out, pe_header, sections, ".sbat", stub_sbat, strlen(stub_sbat));

        /* The data in front of the moved section stays in place, and the padding is zero. */
        uint8_t before[8];
        ASSERT_OK_EQ_ERRNO(pread(out, before, sizeof(before), 0x600), (ssize_t) sizeof(before));
        ASSERT_EQ(before[0], 0xaa);
        assert_zero(out, 0x608, 0x800 - 0x608);
        assert_zero(out, 0x800 + 0x100, 0x100);

        /* The data after the section moves with it. */
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) (0xa00 + STUB_SIZE - 0x708));

        /* The data of a signed image can't move without breaking the signature. */
        _cleanup_close_ int signed_fd = ASSERT_OK(memfd_new("signed"));
        ASSERT_OK_EQ_ERRNO(pwrite(signed_fd, stub, STUB_SIZE, 0), (ssize_t) STUB_SIZE);
        static const uint8_t signature[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        ASSERT_OK(pe_append_signature(signed_fd, signature, sizeof(signature)));
        _cleanup_(pe_writer_freep) PeWriter *signed_w = NULL;
        ASSERT_ERROR(pe_writer_new(signed_fd, /* flags= */ 0, &signed_w), EOPNOTSUPP);
}

TEST(misaligned_section_order) {
        /* The .text data follows the .sbat data, so moving the .sbat data would move the .text data too. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER*) (stub + PE_TEST_SECTION_TABLE_OFFSET);
        s[0].PointerToRawData = htole32(0x600);
        s[1].PointerToRawData = htole32(0x400);
        s[1].SizeOfRawData = htole32(0x100);

        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_ERROR(pe_writer_new(fd, /* flags= */ 0, &w), EOPNOTSUPP);
}

TEST(trailing_data) {
        /* ukify keeps data after the sections and places new sections after it. */
        size_t size = STUB_SIZE + 0x10;
        _cleanup_free_ uint8_t *stub = build_stub(size, 0x400);
        memset(stub + STUB_SIZE, 'x', 0x10);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, size));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) size);

        _cleanup_close_ int cmdline_fd = ASSERT_OK(memfd_new_and_seal_string("cmdline", "quiet"));
        PeWriterSection *s;
        ASSERT_OK(pe_writer_add_section(w, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, cmdline_fd, /* offset= */ 0, 5));
        _cleanup_close_ int out2 = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out2));
        ASSERT_OK_EQ_ERRNO(lseek(out2, 0, SEEK_END), (off_t) (STUB_SIZE + 2 * FILE_ALIGNMENT));

        uint8_t trailing[0x10];
        ASSERT_OK_EQ_ERRNO(pread(out2, trailing, sizeof(trailing), STUB_SIZE), (ssize_t) sizeof(trailing));
        ASSERT_MEMEQ(trailing, stub + STUB_SIZE, sizeof(trailing));
        assert_zero(out2, size, STUB_SIZE + FILE_ALIGNMENT - size);

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out2, &pe_header, &sections));
        ASSERT_EQ(le32toh(sections[2].PointerToRawData), STUB_SIZE + FILE_ALIGNMENT);
}

TEST(short_file) {
        /* The file ends after the section table, before the end of the headers that SizeOfHeaders
         * declares. New sections must not be placed inside the headers. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x300);
        IMAGE_SECTION_HEADER *s = (IMAGE_SECTION_HEADER*) (stub + PE_TEST_SECTION_TABLE_OFFSET);
        s[0].SizeOfRawData = s[0].PointerToRawData = 0;
        s[1].SizeOfRawData = s[1].PointerToRawData = 0;

        size_t size = PE_TEST_SECTION_TABLE_OFFSET + 2 * sizeof(IMAGE_SECTION_HEADER);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, size));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        _cleanup_close_ int cmdline_fd = ASSERT_OK(memfd_new_and_seal_string("cmdline", "quiet"));
        PeWriterSection *ws;
        ASSERT_OK(pe_writer_add_section(w, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &ws));
        ASSERT_OK(pe_writer_section_append_fd(ws, cmdline_fd, /* offset= */ 0, 5));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) (0x400 + FILE_ALIGNMENT));

        _cleanup_free_ PeHeader *pe_header = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, &sections));
        ASSERT_EQ(le32toh(sections[2].PointerToRawData), 0x400U);
        assert_section_data(out, pe_header, sections, ".cmdline", "quiet", 5);
}

TEST(output_is_input) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new("stub"));
        ASSERT_OK_EQ_ERRNO(pwrite(fd, stub, STUB_SIZE, 0), (ssize_t) STUB_SIZE);
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        _cleanup_close_ int cmdline_fd = ASSERT_OK(memfd_new("cmdline"));
        ASSERT_OK_EQ_ERRNO(pwrite(cmdline_fd, "quiet", 5, 0), (ssize_t) 5);
        PeWriterSection *s;
        ASSERT_OK(pe_writer_add_section(w, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, &s));
        ASSERT_OK(pe_writer_section_append_fd(s, cmdline_fd, /* offset= */ 0, 5));

        /* Truncating the output would delete the input data before pe_writer_write() copies it. */
        ASSERT_ERROR(pe_writer_write(w, fd), EINVAL);
        ASSERT_ERROR(pe_writer_write(w, cmdline_fd), EINVAL);
        ASSERT_OK_EQ_ERRNO(lseek(fd, 0, SEEK_END), (off_t) STUB_SIZE);
        ASSERT_OK_EQ_ERRNO(lseek(cmdline_fd, 0, SEEK_END), (off_t) 5);
}

/* The stub is followed by a COFF symbol table with two symbols, a string table, and 'extra' more bytes. */
static uint8_t* build_stub_with_symbols(size_t extra, size_t *ret_size) {
        size_t symbols_size = 2 * 18, size = STUB_SIZE + symbols_size + 8 + extra;
        uint8_t *stub = build_stub(size, 0x400);

        PeHeader *h = (PeHeader*) (stub + PE_TEST_PE_OFFSET);
        h->pe.PointerToSymbolTable = htole32(STUB_SIZE);
        h->pe.NumberOfSymbols = htole32(2);
        memset(stub + STUB_SIZE, 'x', symbols_size);
        /* The string table size includes its own 4 byte size field. */
        stub[STUB_SIZE + symbols_size] = 8;
        memcpy(stub + STUB_SIZE + symbols_size + 4, "abc", 4);

        *ret_size = size;
        return stub;
}

TEST(symbol_table_trailing_data) {
        /* The symbol table is only stripped if it is at the end of the file. */
        size_t size;
        _cleanup_free_ uint8_t *stub = build_stub_with_symbols(1, &size);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, size));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) size);

        _cleanup_free_ uint8_t *data = ASSERT_NOT_NULL(new(uint8_t, size - STUB_SIZE));
        ASSERT_OK_EQ_ERRNO(pread(out, data, size - STUB_SIZE, STUB_SIZE), (ssize_t) (size - STUB_SIZE));
        ASSERT_MEMEQ(data, stub + STUB_SIZE, size - STUB_SIZE);

        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, /* ret_sections= */ NULL));
        ASSERT_EQ(le32toh(pe_header->pe.PointerToSymbolTable), STUB_SIZE);
        ASSERT_EQ(le32toh(pe_header->pe.NumberOfSymbols), 2U);
        ASSERT_EQ(le16toh(pe_header->pe.Characteristics), UINT16_C(0x0022));
}

TEST(symbol_table_certificate_table) {
        /* PointerToSymbolTable points at the certificate table, and NumberOfSymbols is zero. The writer
         * reads the certificate's dwLength as the string table size. The string table then ends at the end
         * of the file, but the certificate table must be kept. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        ((PeHeader*) (stub + PE_TEST_PE_OFFSET))->pe.PointerToSymbolTable = htole32(STUB_SIZE);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new("stub"));
        ASSERT_OK_EQ_ERRNO(pwrite(fd, stub, STUB_SIZE, 0), (ssize_t) STUB_SIZE);

        static const uint8_t signature[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        ASSERT_OK(pe_append_signature(fd, signature, sizeof(signature)));

        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));
        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) (STUB_SIZE + 16));

        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, /* ret_sections= */ NULL));
        ASSERT_EQ(le32toh(pe_header->pe.PointerToSymbolTable), STUB_SIZE);
}

TEST(symbol_table) {
        size_t size;
        _cleanup_free_ uint8_t *stub = build_stub_with_symbols(/* extra= */ 0, &size);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, size));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) STUB_SIZE);

        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, /* ret_sections= */ NULL));
        ASSERT_EQ(le32toh(pe_header->pe.PointerToSymbolTable), 0U);
        ASSERT_EQ(le32toh(pe_header->pe.NumberOfSymbols), 0U);
        ASSERT_TRUE(FLAGS_SET(le16toh(pe_header->pe.Characteristics), IMAGE_FILE_LOCAL_SYMS_STRIPPED));
}

TEST(signature) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new_and_seal("stub", stub, STUB_SIZE));
        _cleanup_(pe_writer_freep) PeWriter *w = NULL;
        ASSERT_OK(pe_writer_new(fd, /* flags= */ 0, &w));

        ASSERT_OK(pe_writer_add_section(w, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, /* ret= */ NULL));
        _cleanup_close_ int out = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w, out));
        uint64_t unsigned_size = ASSERT_OK_ERRNO(lseek(out, 0, SEEK_END));

        /* Signatures are appended at 8 byte boundaries, so use a size that needs padding. */
        static const uint8_t signature[] = { 1, 2, 3, 4, 5 };
        ASSERT_OK(pe_append_signature(out, signature, sizeof(signature)));
        ASSERT_OK(pe_append_signature(out, signature, sizeof(signature)));

        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out, &pe_header, /* ret_sections= */ NULL));
        ASSERT_TRUE(pe_header_is_signed(pe_header));

        const IMAGE_DATA_DIRECTORY *certificate_table =
                pe_header_get_data_directory(pe_header, IMAGE_DATA_DIRECTORY_INDEX_CERTIFICATION_TABLE);
        ASSERT_EQ(le32toh(certificate_table->VirtualAddress), unsigned_size);
        ASSERT_EQ(le32toh(certificate_table->Size), 2U * 16U);
        ASSERT_OK_EQ_ERRNO(lseek(out, 0, SEEK_END), (off_t) (unsigned_size + 2U * 16U));

        /* Each certificate contains the WIN_CERTIFICATE header (dwLength 13, wRevision 0x200, wCertificateType
         * 2), the signature, and 3 bytes of padding. */
        static const uint8_t certificate[16] = { 13, 0, 0, 0, 0x00, 0x02, 0x02, 0x00, 1, 2, 3, 4, 5, 0, 0, 0 };
        uint8_t certificates[2 * sizeof(certificate)];
        ASSERT_OK_EQ_ERRNO(pread(out, certificates, sizeof(certificates), unsigned_size), (ssize_t) sizeof(certificates));
        ASSERT_MEMEQ(certificates, certificate, sizeof(certificate));
        ASSERT_MEMEQ(certificates + sizeof(certificate), certificate, sizeof(certificate));

        uint32_t checksum;
        ASSERT_OK(pe_checksum(out, &checksum));
        ASSERT_EQ(le32toh(pe_header->optional.CheckSum), checksum);

        /* ukify keeps the signature of a signed image when it replaces a section, so the writer does
         * too. */
        _cleanup_(pe_writer_freep) PeWriter *w2 = NULL;
        ASSERT_OK(pe_writer_new(out, /* flags= */ 0, &w2));
        size_t index;
        ASSERT_OK(pe_writer_find_section(w2, ".sbat", /* start= */ 0, &index));
        ASSERT_OK(pe_writer_replace_section(w2, index, &IOVEC_MAKE_STRING("sbat,1,new\n")));

        _cleanup_close_ int out2 = ASSERT_OK(memfd_new("output"));
        ASSERT_OK(pe_writer_write(w2, out2));
        ASSERT_OK_EQ_ERRNO(lseek(out2, 0, SEEK_END), (off_t) (unsigned_size + 2U * 16U));

        _cleanup_free_ PeHeader *pe_header2 = NULL;
        _cleanup_free_ IMAGE_SECTION_HEADER *sections2 = NULL;
        ASSERT_OK(pe_load_headers_and_sections(out2, &pe_header2, &sections2));
        ASSERT_TRUE(pe_header_is_signed(pe_header2));
        ASSERT_EQ(le32toh(pe_header2->optional.CheckSum), 0U);
        assert_section_data(out2, pe_header2, sections2, ".sbat", "sbat,1,new\n", strlen("sbat,1,new\n"));
        /* The new data is shorter than the old data, so check that none of the old data is left. */
        assert_zero(out2, 0x600 + strlen("sbat,1,new\n"), FILE_ALIGNMENT - strlen("sbat,1,new\n"));

        /* New sections cannot go after the certificate table. */
        ASSERT_ERROR(pe_writer_add_section(w2, ".cmdline", IMAGE_SCN_CNT_INITIALIZED_DATA|IMAGE_SCN_MEM_READ, /* ret= */ NULL), EOPNOTSUPP);
}

TEST(signature_malformed_certificate_table) {
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new("stub"));
        ASSERT_OK_EQ_ERRNO(pwrite(fd, stub, STUB_SIZE, 0), (ssize_t) STUB_SIZE);

        static const uint8_t signature[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        ASSERT_OK(pe_append_signature(fd, signature, sizeof(signature)));

        /* The file contains data after the certificate table. */
        ASSERT_OK_EQ_ERRNO(pwrite(fd, (const uint8_t[8]) {}, 8, STUB_SIZE + 16), (ssize_t) 8);
        ASSERT_ERROR(pe_append_signature(fd, signature, sizeof(signature)), EBADMSG);

        /* The certificate table ends at the end of the file, but its end is not aligned to 8 bytes. */
        ASSERT_OK_ERRNO(ftruncate(fd, STUB_SIZE + 16 + 3));
        le32_t size = htole32(16 + 3);
        ASSERT_OK_EQ_ERRNO(pwrite(fd, &size, sizeof(size),
                                  PE_TEST_PE_OFFSET + offsetof(PeHeader, optional.pe32plus_DataDirectory[IMAGE_DATA_DIRECTORY_INDEX_CERTIFICATION_TABLE].Size)),
                           (ssize_t) sizeof(size));
        ASSERT_ERROR(pe_append_signature(fd, signature, sizeof(signature)), EBADMSG);
}

TEST(signature_unaligned_input) {
        /* An unsigned image whose size is not a multiple of 8 is padded before the signature. */
        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE + 3, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new("stub"));
        ASSERT_OK_EQ_ERRNO(pwrite(fd, stub, STUB_SIZE + 3, 0), (ssize_t) STUB_SIZE + 3);

        static const uint8_t signature[] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        ASSERT_OK(pe_append_signature(fd, signature, sizeof(signature)));

        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(fd, &pe_header, /* ret_sections= */ NULL));

        const IMAGE_DATA_DIRECTORY *certificate_table =
                pe_header_get_data_directory(pe_header, IMAGE_DATA_DIRECTORY_INDEX_CERTIFICATION_TABLE);
        ASSERT_EQ(le32toh(certificate_table->VirtualAddress), (uint32_t) STUB_SIZE + 8);
        ASSERT_EQ(le32toh(certificate_table->Size), 16U);
        assert_zero(fd, STUB_SIZE + 3, 5);
}

#if HAVE_OPENSSL
TEST(authenticode_sign_pe) {
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *key = NULL;
        _cleanup_(X509_freep) X509 *cert = NULL;

        if (dlopen_libcrypto(LOG_DEBUG) < 0)
                return (void) log_tests_skipped("libcrypto not available");

        ASSERT_OK(rsa_pkey_new(2048, &key));
        ASSERT_OK(x509_new_self_signed(key, "systemd test", 30, &cert));

        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new("stub"));
        ASSERT_OK_EQ_ERRNO(pwrite(fd, stub, STUB_SIZE, 0), (ssize_t) STUB_SIZE);
        uint64_t unsigned_size = ASSERT_OK_ERRNO(lseek(fd, 0, SEEK_END));

        _cleanup_free_ void *hash = NULL, *signed_hash = NULL;
        size_t hash_size, signed_hash_size;
        ASSERT_OK(pe_hash(fd, sym_EVP_sha256(), &hash, &hash_size));

        ASSERT_OK(authenticode_sign_pe(fd, cert, key));

        _cleanup_free_ PeHeader *pe_header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(fd, &pe_header, /* ret_sections= */ NULL));
        ASSERT_TRUE(pe_header_is_signed(pe_header));

        const IMAGE_DATA_DIRECTORY *certificate_table =
                pe_header_get_data_directory(pe_header, IMAGE_DATA_DIRECTORY_INDEX_CERTIFICATION_TABLE);
        ASSERT_EQ(le32toh(certificate_table->VirtualAddress), unsigned_size);
        ASSERT_OK_EQ_ERRNO(lseek(fd, 0, SEEK_END), (off_t) (unsigned_size + le32toh(certificate_table->Size)));

        uint32_t checksum;
        ASSERT_OK(pe_checksum(fd, &checksum));
        ASSERT_EQ(le32toh(pe_header->optional.CheckSum), checksum);

        /* The Authenticode hash does not cover the certificate table, so signing does not change it. */
        ASSERT_OK(pe_hash(fd, sym_EVP_sha256(), &signed_hash, &signed_hash_size));
        ASSERT_MEMEQ_NN(signed_hash, signed_hash_size, hash, hash_size);
}

/* Adapt Authenticode's SEQUENCE wrapper for the CMS decoder, then verify both the signed attributes
 * and their content digest. Authenticode hashes the SEQUENCE value, excluding its tag and length. */
static bool authenticode_verify_signature(PKCS7 *p7, X509 *cert, const EVP_MD *md) {
        ASN1_TYPE *content = p7->d.sign->contents->d.other;
        ASSERT_EQ(content->type, V_ASN1_SEQUENCE);
        const uint8_t *data = sym_ASN1_STRING_get0_data(content->value.sequence);
        long size;
        int tag, class;
        ASSERT_EQ(sym_ASN1_get_object(&data, &size, &tag, &class,
                                      sym_ASN1_STRING_get_length(content->value.sequence)) & 0x80, 0);

        content->type = V_ASN1_OCTET_STRING;
        _cleanup_free_ uint8_t *der = NULL;
        int der_size = sym_i2d_PKCS7(p7, &der);
        content->type = V_ASN1_SEQUENCE;
        ASSERT_GT(der_size, 0);
        const uint8_t *p = der;
        _cleanup_(CMS_ContentInfo_freep) CMS_ContentInfo *cms = sym_d2i_CMS_ContentInfo(/* a= */ NULL, &p, der_size);
        ASSERT_NOT_NULL(cms);
        CMS_SignerInfo *si = sym_sk_CMS_SignerInfo_value(sym_CMS_get0_SignerInfos(cms), 0);
        sym_CMS_SignerInfo_set1_signer_cert(si, cert);

        _cleanup_(BIO_free_allp) BIO *bio = ASSERT_NOT_NULL(sym_BIO_new(sym_BIO_f_md()));
        ASSERT_OK_POSITIVE(sym_BIO_set_md(bio, md));
        BIO *sink = ASSERT_NOT_NULL(sym_BIO_new(sym_BIO_s_null()));
        ASSERT_NOT_NULL(sym_BIO_push(bio, sink));
        ASSERT_EQ(sym_BIO_write(bio, data, size), size);
        bool valid = sym_CMS_SignerInfo_verify(si) > 0 && sym_CMS_SignerInfo_verify_content(si, bio) > 0;
        sym_ERR_clear_error();
        return valid;
}

TEST(authenticode_sign_pe_mldsa87_p384) {
        if (dlopen_libcrypto(LOG_DEBUG) < 0)
                return (void) log_tests_skipped("libcrypto not available");

        _cleanup_(EVP_PKEY_CTX_freep) EVP_PKEY_CTX *ctx = sym_EVP_PKEY_CTX_new_from_name(
                        /* libctx= */ NULL, "1.3.6.1.5.5.7.6.49", /* propquery= */ NULL);
        if (!ctx) {
                ASSERT_ERROR(log_openssl_errors(LOG_DEBUG, "Composite key management unavailable"), EOPNOTSUPP);
                return (void) log_tests_skipped("OpenSSL does not provide MLDSA87-ECDSA-P384-SHA512");
        }
        const EVP_MD *md = sym_EVP_sha512();
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *key = NULL;
        ASSERT_OK_POSITIVE(sym_EVP_PKEY_keygen_init(ctx));
        ASSERT_OK_POSITIVE(sym_EVP_PKEY_keygen(ctx, &key));
        _cleanup_(X509_freep) X509 *cert = NULL;
        ASSERT_OK(x509_new_self_signed(key, "systemd test", 1, &cert));

        _cleanup_free_ uint8_t *stub = build_stub(STUB_SIZE, 0x400);
        _cleanup_close_ int fd = ASSERT_OK(memfd_new("stub"));
        ASSERT_OK_EQ_ERRNO(pwrite(fd, stub, STUB_SIZE, 0), (ssize_t) STUB_SIZE);
        _cleanup_(EVP_PKEY_freep) EVP_PKEY *other_key = NULL;
        ASSERT_OK_POSITIVE(sym_EVP_PKEY_keygen(ctx, &other_key));
        ASSERT_ERROR(authenticode_sign_pe(fd, cert, other_key), EINVAL);
        ASSERT_OK(authenticode_sign_pe(fd, cert, key));

        _cleanup_free_ PeHeader *header = NULL;
        ASSERT_OK(pe_load_headers_and_sections(fd, &header, /* ret_sections= */ NULL));
        const IMAGE_DATA_DIRECTORY *table = pe_header_get_data_directory(header, IMAGE_DATA_DIRECTORY_INDEX_CERTIFICATION_TABLE);
        ASSERT_EQ(le32toh(table->VirtualAddress), STUB_SIZE);
        ASSERT_OK_EQ_ERRNO(lseek(fd, 0, SEEK_END), (off_t) (STUB_SIZE + le32toh(table->Size)));
        uint32_t checksum;
        ASSERT_OK(pe_checksum(fd, &checksum));
        ASSERT_EQ(le32toh(header->optional.CheckSum), checksum);

        /* Hash the fixture's known ranges independently of pe_hash(), omitting CheckSum and
         * the certificate directory entry. The signature table is outside these ranges. */
        const struct iovec chunks[] = {
                IOVEC_MAKE(stub, 152), IOVEC_MAKE(stub + 156, 76), IOVEC_MAKE(stub + 240, STUB_SIZE - 240),
        };
        _cleanup_free_ void *hash = NULL, *signed_hash = NULL;
        size_t hash_size, signed_hash_size;
        ASSERT_OK(openssl_digest_many(sym_EVP_MD_get0_name(md), chunks, ELEMENTSOF(chunks), &hash, &hash_size));
        ASSERT_OK(pe_hash(fd, md, &signed_hash, &signed_hash_size));
        ASSERT_MEMEQ_NN(signed_hash, signed_hash_size, hash, hash_size);

        WIN_CERTIFICATE_HEADER wh;
        ASSERT_OK_EQ_ERRNO(pread(fd, &wh, sizeof(wh), STUB_SIZE), (ssize_t) sizeof(wh));
        size_t der_size = le32toh(wh.dwLength) - sizeof(wh);
        _cleanup_free_ uint8_t *der = ASSERT_NOT_NULL(new(uint8_t, der_size));
        ASSERT_OK_EQ_ERRNO(pread(fd, der, der_size, STUB_SIZE + sizeof(wh)), (ssize_t) der_size);
        const uint8_t *p = der;
        _cleanup_(PKCS7_freep) PKCS7 *p7 = ASSERT_NOT_NULL(sym_d2i_PKCS7(/* a= */ NULL, &p, der_size));
        ASSERT_PTR_EQ(p, der + der_size);
        PKCS7_SIGNER_INFO *si = sym_sk_PKCS7_SIGNER_INFO_value(p7->d.sign->signer_info, 0);
        ASSERT_EQ(sym_OBJ_obj2nid(si->digest_alg->algorithm), NID_sha512);
        ASSERT_EQ(sym_OBJ_obj2nid(si->digest_enc_alg->algorithm), sym_OBJ_sn2nid("id-mldsa87-ecdsa-p384-sha512"));
        ASSERT_NULL(si->digest_alg->parameter);
        ASSERT_NULL(si->digest_enc_alg->parameter);

        const OPENSSL_STACK *md_algs = (const OPENSSL_STACK*) p7->d.sign->md_algs;
        ASSERT_EQ(sym_OPENSSL_sk_num(md_algs), 1);
        X509_ALGOR *digest_alg = sym_OPENSSL_sk_value(md_algs, 0);
        ASSERT_EQ(sym_OBJ_obj2nid(digest_alg->algorithm), NID_sha512);
        ASSERT_NULL(digest_alg->parameter);

        /* RFC 6211: SHA-512 followed by the implicitly tagged composite signature algorithm, with
         * absent parameters and no macAlgorithm. Check the wire encoding independently of the signer. */
        static const uint8_t expected_protection[] = {
                0x30, 0x19, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
                0xa1, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 0x31,
        };
        const ASN1_TYPE *protection = ASSERT_NOT_NULL(sym_PKCS7_get_signed_attribute(
                        si, sym_OBJ_sn2nid("id-aa-CMSAlgorithmProtection")));
        ASSERT_EQ(protection->type, V_ASN1_SEQUENCE);
        ASSERT_MEMEQ_NN(sym_ASN1_STRING_get0_data(protection->value.sequence),
                        sym_ASN1_STRING_get_length(protection->value.sequence),
                        expected_protection, sizeof(expected_protection));

        ASN1_STRING *idc = p7->d.sign->contents->d.other->value.sequence;
        size_t idc_size = sym_ASN1_STRING_get_length(idc);
        ASSERT_GE(idc_size, hash_size);
        ASSERT_MEMEQ(sym_ASN1_STRING_get0_data(idc) + idc_size - hash_size, hash, hash_size);
        ASSERT_TRUE(authenticode_verify_signature(p7, cert, md));
        uint8_t *protected_algorithm = (uint8_t*) sym_ASN1_STRING_get0_data(protection->value.sequence) + sizeof(expected_protection) - 1;
        *protected_algorithm ^= 1;
        ASSERT_FALSE(authenticode_verify_signature(p7, cert, md));
        *protected_algorithm ^= 1;
        /* Corrupt each component's signature independently, and then the signed content. */
        uint8_t *signature = (uint8_t*) sym_ASN1_STRING_get0_data(si->enc_digest);
        FOREACH_ELEMENT(offset, ((size_t[]) { 0, sym_ASN1_STRING_get_length(si->enc_digest) - 1 })) {
                signature[*offset] ^= 1;
                ASSERT_FALSE(authenticode_verify_signature(p7, cert, md));
                signature[*offset] ^= 1;
        }
        uint8_t *image_hash = (uint8_t*) sym_ASN1_STRING_get0_data(idc) + idc_size - 1;
        *image_hash ^= 1;
        ASSERT_FALSE(authenticode_verify_signature(p7, cert, md));
        *image_hash ^= 1;

        /* External-signature attachment must reproduce the online result. */
        _cleanup_close_ int offline_fd = ASSERT_OK(memfd_new("offline stub"));
        ASSERT_OK_EQ_ERRNO(pwrite(offline_fd, stub, STUB_SIZE, 0), (ssize_t) STUB_SIZE);
        _cleanup_(x509_attribute_free_manyp) STACK_OF(X509_ATTRIBUTE) *attrs = TAKE_PTR(si->auth_attr);
        _cleanup_(iovec_done) struct iovec external_signature = {};
        ASSERT_TRUE(iovec_memdup(&IOVEC_MAKE(signature, sym_ASN1_STRING_get_length(si->enc_digest)), &external_signature));
        ASSERT_OK(authenticode_sign_pe_full(offline_fd, cert, /* private_key= */ NULL, &attrs, &external_signature));
        _cleanup_free_ uint8_t *copy = ASSERT_NOT_NULL(new(uint8_t, der_size));
        ASSERT_OK_EQ_ERRNO(pread(offline_fd, copy, der_size, STUB_SIZE + sizeof(wh)), (ssize_t) der_size);
        ASSERT_MEMEQ(copy, der, der_size);
}

#endif

DEFINE_TEST_MAIN(LOG_DEBUG);
