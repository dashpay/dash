// Copyright (c) 2014-2025 The Dash Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <cachemap.h>
#include <streams.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(cachemap_tests)

static bool Compare(const CacheMap<int,int>& cmap1, const CacheMap<int,int>& cmap2)
{
    if(cmap1.GetMaxSize() != cmap2.GetMaxSize()) {
        return false;
    }

    if(cmap1.GetSize() != cmap2.GetSize()) {
        return false;
    }

    const auto contains_all = [](const auto& target, const auto& source) {
        for (const auto& item : source.GetItemList()) {
            int value{0};
            if (!target.HasKey(item.key) || !target.Get(item.key, value) || value != item.value) {
                return false;
            }
        }
        return true;
    };
    return contains_all(cmap2, cmap1) && contains_all(cmap1, cmap2);
}

BOOST_AUTO_TEST_CASE(cachemap_test)
{
    CacheMap<int,int> cmapTest1(10);
    BOOST_CHECK(cmapTest1.GetMaxSize() == 10);
    BOOST_CHECK(cmapTest1.GetSize() == 0);

    cmapTest1.Insert(-1, -1);
    BOOST_CHECK(cmapTest1.GetSize() == 1);
    BOOST_CHECK(cmapTest1.HasKey(-1) == true);

    // make sure that insert fails to update already existing key
    BOOST_CHECK(cmapTest1.Insert(-1, -2) == false);
    int nValRet = 0;
    BOOST_CHECK(cmapTest1.Get(-1, nValRet) == true);
    BOOST_CHECK(nValRet == -1);
    BOOST_CHECK(cmapTest1.GetSize() == 1);

    for(int i = 0; i < 10; ++i) {
        cmapTest1.Insert(i, i);
    }
    BOOST_CHECK(cmapTest1.GetSize() == 10);
    for(int i = 0; i < 10; ++i) {
        int nVal = 0;
        BOOST_CHECK(cmapTest1.Get(i, nVal) == true);
        BOOST_CHECK(nVal == i);
    }

    // check that the map no longer contains the first item
    BOOST_CHECK(cmapTest1.HasKey(-1) == false);

    cmapTest1.Erase(5);
    BOOST_CHECK(cmapTest1.GetSize() == 9);
    BOOST_CHECK(cmapTest1.HasKey(5) == false);

    int expected[] = { 0, 1, 2, 3, 4, 6, 7, 8, 9 };
    for(size_t i = 0; i < 9; ++i) {
        int nVal = 0;
        int eVal = expected[i];
        BOOST_CHECK(cmapTest1.Get(eVal, nVal) == true);
        BOOST_CHECK(nVal == eVal);
    }

    DataStream ss{};
    ss << cmapTest1;
    CacheMap<int,int> mapTest2;
    ss >> mapTest2;
    BOOST_CHECK(Compare(cmapTest1, mapTest2));

    CacheMap<int,int> mapTest3(cmapTest1);
    BOOST_CHECK(Compare(cmapTest1, mapTest3));

    CacheMap<int,int> mapTest4;
    mapTest4 = cmapTest1;
    BOOST_CHECK(Compare(cmapTest1, mapTest4));
}

BOOST_AUTO_TEST_CASE(capacity_limits)
{
    CacheMap<int,int> cache(0);
    BOOST_CHECK(!cache.Insert(1, 1));
    BOOST_CHECK_EQUAL(cache.GetSize(), 0);
    BOOST_CHECK(!cache.HasKey(1));

    cache.Clear();
    cache.SetMaxSize(10);
    for (int i = 0; i < 10; ++i) {
        BOOST_REQUIRE(cache.Insert(i, i));
    }
    cache.SetMaxSize(5);
    BOOST_CHECK_EQUAL(cache.GetSize(), 5);
    for (int i = 0; i < 10; ++i) {
        int value = -1;
        if (i < 5) {
            BOOST_CHECK(!cache.Get(i, value));
        } else {
            BOOST_CHECK(cache.Get(i, value));
            BOOST_CHECK_EQUAL(value, i);
        }
    }
    cache.SetMaxSize(0);
    BOOST_CHECK_EQUAL(cache.GetSize(), 0);
    BOOST_CHECK(!cache.HasKey(9));
    BOOST_CHECK(!cache.Insert(1, 1));
}

BOOST_AUTO_TEST_SUITE_END()
