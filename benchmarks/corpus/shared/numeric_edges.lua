local infinity = 1e308 * 1e308
local not_a_number = 0 / 0
local negative_zero = -0
local checks = {
    infinity == math.huge,
    not_a_number ~= not_a_number,
    1 / negative_zero == -math.huge,
    0x10 + 1 == 17,
    9007199254740991 - 9007199254740990 == 1,
    1e-300 > 0,
}
print("numbers", checks[1], checks[2], checks[3], checks[4], checks[5], checks[6])
