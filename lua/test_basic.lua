-- test_basic.lua - Basic Lua functionality tests
local pass, fail = 0, 0

local function test(name, fn)
    local ok, err = pcall(fn)
    if ok then
        pass = pass + 1
        print("  ✓ " .. name)
    else
        fail = fail + 1
        print("  ✗ " .. name .. ": " .. tostring(err))
    end
end

print("=== 1. Basic Types & Operations ===")

test("nil", function() assert(nil == nil) end)
test("boolean", function() assert(true and not false) end)
test("integer arithmetic", function()
    local a, b = 10, 3
    assert(a + b == 13)
    assert(a - b == 7)
    assert(a * b == 30)
    assert(a % b == 1)
    assert(a ^ 2 == 100)
end)
test("float arithmetic", function()
    local a, b = 10.5, 3.2
    assert(math.abs((a + b) - 13.7) < 0.001)
    assert(math.abs((a * b) - 33.6) < 0.001)
end)
test("string operations", function()
    local s = "Hello" .. " " .. "World"
    assert(#s == 11)
    assert(s:upper() == "HELLO WORLD")
    assert(s:sub(1, 5) == "Hello")
end)
test("string formatting", function()
    assert(string.format("%d", 42) == "42")
    assert(string.format("%.2f", 3.14) == "3.14")
    assert(string.format("%s!", "test") == "test!")
end)

print("\n=== 2. Control Flow ===")

test("if/elseif/else", function()
    local x = 10
    if x > 20 then assert(false)
    elseif x > 5 then assert(true)
    else assert(false) end
end)
test("while loop", function()
    local sum, i = 0, 1
    while i <= 100 do sum = sum + i; i = i + 1 end
    assert(sum == 5050)
end)
test("repeat/until", function()
    local n = 0
    repeat n = n + 1 until n >= 10
    assert(n == 10)
end)
test("numeric for", function()
    local sum = 0
    for i = 1, 100 do sum = sum + i end
    assert(sum == 5050)
end)
test("for with step", function()
    local sum = 0
    for i = 0, 10, 2 do sum = sum + i end
    assert(sum == 30)
end)
test("break", function()
    local n = 0
    for i = 1, 100 do
        if i > 10 then break end
        n = n + 1
    end
    assert(n == 10)
end)
test("goto", function()
    local n = 0
    ::again::
    n = n + 1
    if n < 5 then goto again end
    assert(n == 5)
end)

print("\n=== 3. Functions & Closures ===")

test("basic function", function()
    local function add(a, b) return a + b end
    assert(add(3, 4) == 7)
end)
test("multiple returns", function()
    local function multi() return 1, 2, 3 end
    local a, b, c = multi()
    assert(a == 1 and b == 2 and c == 3)
end)
test("closure", function()
    local function counter()
        local n = 0
        return function() n = n + 1; return n end
    end
    local c = counter()
    assert(c() == 1)
    assert(c() == 2)
    assert(c() == 3)
end)
test("variadic", function()
    local function sum(...)
        local s = 0
        for _, v in ipairs({...}) do s = s + v end
        return s
    end
    assert(sum(1, 2, 3, 4) == 10)
end)
test("tail call", function()
    local function fact(n, acc)
        acc = acc or 1
        if n <= 1 then return acc end
        return fact(n - 1, n * acc)
    end
    assert(fact(10) == 3628800)
end)
test("anonymous function", function()
    local fn = function(x) return x * 2 end
    assert(fn(5) == 10)
end)

print("\n=== 4. Tables ===")

test("table creation", function()
    local t = {1, 2, 3, a = "hello", b = "world"}
    assert(t[1] == 1)
    assert(t.a == "hello")
end)
test("table.insert/remove", function()
    local t = {1, 2, 3}
    table.insert(t, 4)
    assert(#t == 4)
    table.remove(t, 1)
    assert(t[1] == 2)
end)
test("table.sort", function()
    local t = {3, 1, 4, 1, 5, 9, 2, 6}
    table.sort(t)
    for i = 2, #t do assert(t[i] >= t[i-1]) end
end)
test("table.concat", function()
    local t = {"a", "b", "c"}
    assert(table.concat(t, ",") == "a,b,c")
end)
test("nested tables", function()
    local t = {{1, 2}, {3, 4}}
    assert(t[1][1] == 1)
    assert(t[2][2] == 4)
end)
test("table iteration with pairs", function()
    local t = {a=1, b=2, c=3}
    local count = 0
    for k, v in pairs(t) do count = count + v end
    assert(count == 6)
end)
test("table iteration with ipairs", function()
    local t = {10, 20, 30}
    local sum = 0
    for i, v in ipairs(t) do sum = sum + v end
    assert(sum == 60)
end)
test("metatable __index", function()
    local mt = {__index = function(t, k) return k:upper() end}
    local t = setmetatable({}, mt)
    assert(t.hello == "HELLO")
end)
test("metatable __add", function()
    local mt = {__add = function(a, b) return setmetatable({v=a.v+b.v}, getmetatable(a)) end}
    local a = setmetatable({v=3}, mt)
    local b = setmetatable({v=4}, mt)
    assert((a + b).v == 7)
end)
test("metatable __tostring", function()
    local mt = {__tostring = function(t) return "MyObj:" .. t.v end}
    local t = setmetatable({v=42}, mt)
    assert(tostring(t) == "MyObj:42")
end)

print("\n=== 5. String Library ===")

test("string.find", function()
    local s, e = string.find("hello world", "world")
    assert(s == 7 and e == 11)
end)
test("string.gsub", function()
    local s, n = string.gsub("hello hello", "hello", "bye")
    assert(s == "bye bye" and n == 2)
end)
test("string.match", function()
    local year, month, day = string.match("2024-01-15", "(%d+)-(%d+)-(%d+)")
    assert(year == "2024" and month == "01" and day == "15")
end)
test("string.rep", function()
    assert(string.rep("ab", 3) == "ababab")
end)
test("string.reverse", function()
    assert(string.reverse("hello") == "olleh")
end)
test("string.byte/char", function()
    assert(string.byte("A") == 65)
    assert(string.char(65) == "A")
end)

print("\n=== 6. Math Library ===")

test("math.abs", function() assert(math.abs(-5) == 5) end)
test("math.floor/ceil", function()
    assert(math.floor(3.7) == 3)
    assert(math.ceil(3.2) == 4)
end)
test("math.sqrt", function() assert(math.sqrt(16) == 4) end)
test("math.sin/cos", function()
    assert(math.abs(math.sin(0)) < 0.001)
    assert(math.abs(math.cos(0) - 1) < 0.001)
end)
test("math.log/exp", function()
    assert(math.abs(math.log(math.exp(1)) - 1) < 0.001)
end)
test("math.max/min", function()
    assert(math.max(1, 5, 3) == 5)
    assert(math.min(1, 5, 3) == 1)
end)
test("math.random", function()
    local n = math.random(1, 100)
    assert(n >= 1 and n <= 100)
end)
test("math.type", function()
    assert(math.type(42) == "integer")
    assert(math.type(3.14) == "float")
end)

print("\n=== 7. Coroutines ===")

test("basic coroutine", function()
    local co = coroutine.create(function()
        coroutine.yield(1)
        coroutine.yield(2)
        return 3
    end)
    assert(coroutine.resume(co))
    assert(coroutine.resume(co))
    local ok, val = coroutine.resume(co)
    assert(ok and val == 3)
end)
test("coroutine as iterator", function()
    local function gen()
        return coroutine.wrap(function()
            for i = 1, 5 do coroutine.yield(i) end
        end)
    end
    local sum = 0
    for v in gen() do sum = sum + v end
    assert(sum == 15)
end)

print("\n=== 8. Error Handling ===")

test("pcall", function()
    local ok, err = pcall(function() error("test error") end)
    assert(not ok)
    assert(tostring(err):find("test error"))
end)
test("xpcall", function()
    local ok, err = xpcall(
        function() error("test") end,
        function(e) return "caught: " .. tostring(e) end
    )
    assert(not ok)
    assert(err:find("caught:"))
end)
test("error with level", function()
    local function inner() error("inner error", 2) end
    local function outer() inner() end
    local ok, err = pcall(outer)
    assert(not ok)
end)

print("\n=== 9. OOP Patterns ===")

test("class with metatable", function()
    local Dog = {}
    Dog.__index = Dog
    function Dog.new(name) return setmetatable({name=name}, Dog) end
    function Dog:bark() return self.name .. " says woof!" end

    local d = Dog.new("Rex")
    assert(d:bark() == "Rex says woof!")
end)
test("inheritance", function()
    local Animal = {}
    Animal.__index = Animal
    function Animal.new(name) return setmetatable({name=name}, Animal) end
    function Animal:alive() return true end

    local Dog = setmetatable({}, {__index = Animal})
    Dog.__index = Dog
    function Dog.new(name) return setmetatable(Animal.new(name), Dog) end

    local d = Dog.new("Rex")
    assert(d:alive())
    assert(d.name == "Rex")
end)

print("\n=== 10. Bitwise Operations ===")

test("band/bor/bxor", function()
    assert(0xFF & 0x0F == 0x0F)
    assert(0xF0 | 0x0F == 0xFF)
    assert(0xFF ~ 0x0F == 0xF0)
end)
test("shift", function()
    assert(1 << 8 == 256)
    assert(256 >> 4 == 16)
end)
test("bnot", function()
    assert(~0 == -1)
end)

print("\n=== 11. UTF-8 Library ===")

test("utf8.len", function()
    assert(utf8.len("hello") == 5)
    -- Chinese character test
    assert(utf8.len("你好") == 2)
end)
test("utf8.char", function()
    assert(utf8.char(0x4F60, 0x597D) == "你好")
end)
test("utf8.codepoint", function()
    local s = "你好"
    assert(utf8.codepoint(s, 1, 1) == 0x4F60)
end)

print("\n=== 12. Ternary (custom opcode) ===")

test("ternary true", function()
    local x = true
    local r = x and 42 or 0
    assert(r == 42)
end)
test("ternary false", function()
    local x = false
    local r = x and 42 or 0
    assert(r == 0)
end)
test("ternary nil", function()
    local x = nil
    local r = x and "yes" or "no"
    assert(r == "no")
end)

print("\n=== 13. Complex Patterns ===")

test("memoization", function()
    local cache = {}
    local function fib(n)
        if n <= 1 then return n end
        if cache[n] then return cache[n] end
        cache[n] = fib(n-1) + fib(n-2)
        return cache[n]
    end
    assert(fib(30) == 832040)
end)
test("partial application", function()
    local function add(a)
        return function(b) return a + b end
    end
    local add5 = add(5)
    assert(add5(3) == 8)
end)
test("map/filter/reduce", function()
    local function map(t, fn)
        local r = {}
        for i, v in ipairs(t) do r[i] = fn(v) end
        return r
    end
    local function filter(t, fn)
        local r = {}
        for _, v in ipairs(t) do if fn(v) then r[#r+1] = v end end
        return r
    end
    local t = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10}
    local evens = filter(t, function(x) return x % 2 == 0 end)
    local doubled = map(evens, function(x) return x * 2 end)
    local sum = 0
    for _, v in ipairs(doubled) do sum = sum + v end
    assert(sum == 60) -- (2+4+6+8+10)*2
end)
test("stateful iterator", function()
    local function enum(t)
        local i = 0
        return function()
            i = i + 1
            if i <= #t then return i, t[i] end
        end
    end
    local result = {}
    for k, v in enum({"a", "b", "c"}) do result[k] = v end
    assert(result[1] == "a" and result[3] == "c")
end)
test("string pattern matching", function()
    -- Extract all numbers from a string
    local s = "abc 123 def 456 ghi 789"
    local nums = {}
    for n in s:gmatch("%d+") do nums[#nums+1] = tonumber(n) end
    assert(nums[1] == 123 and nums[2] == 456 and nums[3] == 789)
end)
test("table as set", function()
    local set = {}
    local function add(s, v) s[v] = true end
    local function has(s, v) return s[v] == true end
    add(set, "a"); add(set, "b"); add(set, "a")
    local count = 0
    for _ in pairs(set) do count = count + 1 end
    assert(count == 2)
    assert(has(set, "a"))
end)
test("deep copy", function()
    local function deepcopy(t)
        if type(t) ~= "table" then return t end
        local r = {}
        for k, v in pairs(t) do r[deepcopy(k)] = deepcopy(v) end
        return setmetatable(r, getmetatable(t))
    end
    local orig = {a=1, b={c=2, d={3,4}}}
    local copy = deepcopy(orig)
    copy.b.c = 99
    assert(orig.b.c == 2) -- original unchanged
end)

print("\n" .. string.rep("=", 50))
print(string.format("Results: %d passed, %d failed", pass, fail))
if fail > 0 then
    print("SOME TESTS FAILED!")
    os.exit(1)
else
    print("ALL TESTS PASSED!")
    os.exit(0)
end
