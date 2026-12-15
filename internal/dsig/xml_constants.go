package dsig

type AlgorithmID string

func (id AlgorithmID) String() string {
	return string(id)
}

func init() {
	for hash, id := range digestAlgorithmIdentifiers {
		digestAlgorithmsByIdentifier[id] = hash
	}
}
