package detect

import "strings"

// Vercmp compara dos versiones con la semántica de ALPM. Devuelve -1, 0 o 1.
func Vercmp(a, b string) int {
	if a == b {
		return 0
	}
	epochA, versionA, releaseA := parseEVR(a)
	epochB, versionB, releaseB := parseEVR(b)

	if result := rpmvercmp(epochA, epochB); result != 0 {
		return result
	}
	if result := rpmvercmp(versionA, versionB); result != 0 {
		return result
	}
	if releaseA != "" && releaseB != "" {
		return rpmvercmp(releaseA, releaseB)
	}
	return 0
}

func parseEVR(evr string) (epoch, version, release string) {
	index := 0
	for index < len(evr) && isDigit(evr[index]) {
		index++
	}
	if index < len(evr) && evr[index] == ':' {
		epoch = evr[:index]
		if epoch == "" {
			epoch = "0"
		}
		version = evr[index+1:]
	} else {
		epoch = "0"
		version = evr
	}
	if index := strings.LastIndexByte(version, '-'); index >= 0 {
		release = version[index+1:]
		version = version[:index]
	}
	return epoch, version, release
}

func rpmvercmp(a, b string) int {
	if a == b {
		return 0
	}
	one, two := a, b

	for len(one) > 0 || len(two) > 0 {
		for len(one) > 0 && !isAlnum(one[0]) && one[0] != '~' {
			one = one[1:]
		}
		for len(two) > 0 && !isAlnum(two[0]) && two[0] != '~' {
			two = two[1:]
		}

		oneTilde := len(one) > 0 && one[0] == '~'
		twoTilde := len(two) > 0 && two[0] == '~'
		if oneTilde || twoTilde {
			if !oneTilde {
				return 1
			}
			if !twoTilde {
				return -1
			}
			one, two = one[1:], two[1:]
			continue
		}

		if len(one) == 0 || len(two) == 0 {
			break
		}

		var segmentOne, segmentTwo string
		numeric := isDigit(one[0])
		if numeric {
			segmentOne, one = takeWhile(one, isDigit)
			segmentTwo, two = takeWhile(two, isDigit)
		} else {
			segmentOne, one = takeWhile(one, isAlpha)
			segmentTwo, two = takeWhile(two, isAlpha)
		}

		if segmentOne == "" {
			return -1
		}
		if segmentTwo == "" {
			if numeric {
				return 1
			}
			return -1
		}

		if numeric {
			segmentOne = strings.TrimLeft(segmentOne, "0")
			segmentTwo = strings.TrimLeft(segmentTwo, "0")
			if len(segmentOne) > len(segmentTwo) {
				return 1
			}
			if len(segmentTwo) > len(segmentOne) {
				return -1
			}
		}
		if segmentOne != segmentTwo {
			if segmentOne < segmentTwo {
				return -1
			}
			return 1
		}
	}

	if len(one) == 0 && len(two) == 0 {
		return 0
	}
	if len(one) == 0 {
		return -1
	}
	return 1
}

func takeWhile(value string, keep func(byte) bool) (string, string) {
	index := 0
	for index < len(value) && keep(value[index]) {
		index++
	}
	return value[:index], value[index:]
}

func isDigit(value byte) bool { return value >= '0' && value <= '9' }

func isAlpha(value byte) bool {
	return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z')
}

func isAlnum(value byte) bool { return isDigit(value) || isAlpha(value) }
