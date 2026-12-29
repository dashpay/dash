// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <cachemultimap.h>
#include <streams.h>

#include <algorithm>
#include <iostream>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(cachemultimap_tests)

static bool Compare(const CacheMultiMap<int,int>& cmmap1, const CacheMultiMap<int,int>& cmmap2)
{
    if(cmmap1.GetMaxSize() != cmmap2.GetMaxSize()) {
        std::cout << "Compare returning false: max size mismatch" << std::endl;
        return false;
    }

    if(cmmap1.GetSize() != cmmap2.GetSize()) {
        std::cout << "Compare returning false: size mismatch" << std::endl;
        return false;
    }

    return std::ranges::equal(cmmap1.GetItemList(), cmmap2.GetItemList(),
                              [](const auto& a, const auto& b) { return a.key == b.key && a.value == b.value; });
}

BOOST_AUTO_TEST_CASE(cachemultimap_test)
{
    CacheMultiMap<int,int> cmmapTest1(10);
    BOOST_CHECK(cmmapTest1.GetMaxSize() == 10);
    BOOST_CHECK(cmmapTest1.GetSize() == 0);

    cmmapTest1.Insert(-1, -1);
    BOOST_CHECK(cmmapTest1.GetSize() == 1);
    BOOST_CHECK(cmmapTest1.HasKey(-1) == true);

    for(int i = 0; i < 10; ++i) {
        cmmapTest1.Insert(i, i);
    }
    BOOST_CHECK(cmmapTest1.GetSize() == 10);
    for(int i = 0; i < 10; ++i) {
        int nVal = 0;
        BOOST_CHECK(cmmapTest1.Get(i, nVal) == true);
        BOOST_CHECK(nVal == i);
    }

    // check that the map no longer contains the first item
    BOOST_CHECK(cmmapTest1.HasKey(-1) == false);

    cmmapTest1.Erase(5);
    BOOST_CHECK(cmmapTest1.GetSize() == 9);
    BOOST_CHECK(cmmapTest1.HasKey(5) == false);

    for (int key : {0, 1, 2, 3, 4, 6, 7, 8, 9}) {
        BOOST_TEST_CONTEXT("key = " << key)
        {
            int value{0};
            const bool found = cmmapTest1.Get(key, value);
            BOOST_CHECK(found);
            if (found) BOOST_CHECK_EQUAL(value, key);
        }
    }

    cmmapTest1.Insert(5, 2);
    cmmapTest1.Insert(5, 1);
    cmmapTest1.Insert(5, 4);
    BOOST_CHECK(cmmapTest1.GetSize() == 10);

    // check that 2 keys have been removed
    BOOST_CHECK(cmmapTest1.HasKey(0) == false);
    BOOST_CHECK(cmmapTest1.HasKey(1) == false);
    BOOST_CHECK(cmmapTest1.HasKey(2) == true);

    const std::vector<int> expected{1, 2, 4};
    std::vector<int> vecVals;
    BOOST_CHECK(cmmapTest1.GetAll(5, vecVals) == true);
    BOOST_CHECK_EQUAL_COLLECTIONS(vecVals.begin(), vecVals.end(), expected.begin(), expected.end());

    DataStream ss{};
    ss << cmmapTest1;
    CacheMultiMap<int,int> cmmapTest2;
    ss >> cmmapTest2;

    std::vector<int> vecVals2;
    BOOST_CHECK(cmmapTest2.GetAll(5, vecVals2) == true);
    BOOST_CHECK_EQUAL_COLLECTIONS(vecVals2.begin(), vecVals2.end(), expected.begin(), expected.end());

    BOOST_CHECK(Compare(cmmapTest1, cmmapTest2));

    CacheMultiMap<int,int> cmmapTest3(cmmapTest1);
    BOOST_CHECK(Compare(cmmapTest1, cmmapTest3));

    CacheMultiMap<int,int> mapTest4;
    mapTest4 = cmmapTest1;
    BOOST_CHECK(Compare(cmmapTest1, mapTest4));

    // copies must keep working after the source's storage is gone
    cmmapTest1.Clear();
    for (auto* copy : {&cmmapTest3, &mapTest4}) {
        std::vector<int> vals;
        BOOST_CHECK(copy->GetAll(5, vals));
        BOOST_CHECK_EQUAL_COLLECTIONS(vals.begin(), vals.end(), expected.begin(), expected.end());
        copy->Erase(5);
        BOOST_CHECK(!copy->HasKey(5));
    }
}

BOOST_AUTO_TEST_CASE(same_key_eviction_at_capacity)
{
    CacheMultiMap<int,int> cache(1);
    BOOST_REQUIRE(cache.Insert(42, 1));
    BOOST_CHECK(!cache.Insert(42, 1));
    BOOST_REQUIRE(cache.Insert(42, 2));
    BOOST_CHECK_EQUAL(cache.GetSize(), 1);
    int value = 0;
    BOOST_CHECK(cache.Get(42, value));
    BOOST_CHECK_EQUAL(value, 2);
}

BOOST_AUTO_TEST_CASE(capacity_limits)
{
    CacheMultiMap<int,int> cache(0);
    BOOST_CHECK(!cache.Insert(1, 1));
    BOOST_CHECK_EQUAL(cache.GetSize(), 0);
    BOOST_CHECK(!cache.HasKey(1));

    cache.Clear();
    cache.SetMaxSize(10);
    for (int i = 0; i < 10; ++i) {
        BOOST_REQUIRE(cache.Insert(i / 2, i));
    }
    cache.SetMaxSize(5);
    BOOST_CHECK_EQUAL(cache.GetSize(), 5);
    for (int i = 0; i < 5; ++i) {
        std::vector<int> values;
        const bool found = cache.GetAll(i, values);
        if (i < 2) {
            BOOST_CHECK(!found);
        } else {
            BOOST_CHECK(found);
            const std::vector<int> expected = i == 2 ? std::vector<int>{5} : std::vector<int>{i * 2, i * 2 + 1};
            BOOST_CHECK_EQUAL_COLLECTIONS(values.begin(), values.end(), expected.begin(), expected.end());
        }
    }
    cache.SetMaxSize(0);
    BOOST_CHECK_EQUAL(cache.GetSize(), 0);
    BOOST_CHECK(!cache.HasKey(4));
    BOOST_CHECK(!cache.Insert(1, 1));
}

BOOST_AUTO_TEST_CASE(find_returns_the_stored_value)
{
    CacheMultiMap<int, int> cmmap(5);
    BOOST_REQUIRE(cmmap.Insert(1, 2));
    BOOST_CHECK(cmmap.Find(1, 2) == std::optional<int>{2});
    BOOST_CHECK(!cmmap.Find(1, 3));
    BOOST_CHECK(!cmmap.Find(2, 2));
}

BOOST_AUTO_TEST_SUITE_END()
