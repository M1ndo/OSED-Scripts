#!/bin/bash

DIR="$1"
ACTION="$2"

if [ -z "$DIR" ]; then 
  printf "Supply a directory\n"
  exit 1
fi 

function search_mov() {
  # ropper --file "$1"  --search "mov e?x, esp"
  ropper --file "$1"  --search "mov %, esp"
}


function custom() { 
  FILENAME=$(basename "$1")
  ROPgadget --binary "$1" --only "pop|push|mov|ret|inc|dec" --badbytes '00|09|20|0a|0b|0c|0d' > output/$FILENAME.gadget
}

function all() { 
  FILENAME=$(basename "$1")
  ROPgadget --binary "$1" --badbytes '00|09|20|0a|0b|0c|0d' --depth 5 > output/$FILENAME.gadget
}

if [ ! -d "output" ]; then 
  mkdir output 
fi

# Find files that end with .dll or .exe
find "$DIR" -type f \( -name "*.dll" -o -name "*.exe" \) -print | while read -r file; do
  if [[ -z "$ACTION" ]]; then
    echo "Do nothing he's mine"
    exit 1
  fi
  
  if [[ "$ACTION" == "find" ]]; then
    search_mov "$file"
  elif [[ "$ACTION" == "custom" ]]; then
    custom "$file"
  elif [[ "$ACTION" == "all" ]]; then
    all "$file"
  else
    echo "Do nothing he's mine"
  fi
done
