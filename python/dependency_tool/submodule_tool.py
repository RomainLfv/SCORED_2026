from collections import defaultdict
import subprocess
import psycopg2
from time import sleep

from tqdm import tqdm

connection_params = {
    "host": "localhost",
    "port": "5433",
    "dbname": "swhosv",
    "user": "postgres",
    "password": "password",
}
# Function to check if the swhid exists in the database
def check_swhid_exists(conn, swhid_to_check):
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT 1
                FROM cve_swhid_mapping
                WHERE vulnerable_swhid = %s
                LIMIT 1;
                """,
                (swhid_to_check,),
            )
            return cursor.fetchone() is not None
    except psycopg2.DatabaseError as e:
        print(f"Database error: {swhid_to_check}")
        raise

def create_materialized_view(conn):
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                CREATE MATERIALIZED VIEW cve_mapping AS
                SELECT csm.vulnerable_swhid, r.cveid
                FROM cve_swhid_mapping csm
                JOIN ranges r ON csm.range_id = r.id;
                """
            )
            conn.commit()
            print("Materialized view 'cve_mapping' created successfully.")
    except psycopg2.DatabaseError as e:
        print(f"Database error: {e}")
        conn.rollback()
        
        
def extract_dependencies(repo_path) -> dict[str, str]:
    result = subprocess.run(
        ["git", "submodule", "status"],
        capture_output=True,
        text=True,
        check=True,
        cwd=repo_path,
    )

    dependencies = {
        parts[1]: parts[0]
        for dependency in result.stdout.splitlines()
        if (parts := dependency[1:].split(" ")[:2])
    }

    return dependencies

# Function to get the corresponding cve for an swhid
def get_cve_for_swhid(conn, swhid_to_check):
    if not check_swhid_exists(conn, swhid_to_check):
        return None

    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                SELECT cveid
                FROM cve_mapping
                WHERE vulnerable_swhid = %s;
                """,
                (swhid_to_check,),
            )
            results = cursor.fetchall()
            return [row[0] for row in results] if results else None
    except psycopg2.DatabaseError as e:
        print(f"Database error: {e}")
        return None
    
def detect_vulnerabilities(repo_map):
    with psycopg2.connect(**connection_params) as conn:
        create_materialized_view(conn)
        vuln_map = list()
        with tqdm(total=len(repo_map), desc="Fetching Repositories", unit="repo") as pbar:
            for dep_url, commit_hash in repo_map.items():
                corresponding_cves = get_cve_for_swhid(conn, commit_hash)
                if corresponding_cves:
                    for corresponding_cve in corresponding_cves:
                        vuln_map.append((dep_url,commit_hash, corresponding_cve))
                pbar.update(1)
        return vuln_map

import argparse

def main():
    
    parser = argparse.ArgumentParser(
                    prog='submodule dependency analysis')
    parser.add_argument('repopath',help='Path to the local repository to analyse.')
    
    args = parser.parse_args()
    repo_path = args.repopath
    repo_map = extract_dependencies(repo_path)
    detected_vulns = detect_vulnerabilities(repo_map)
    for (dep_url, commit_hash, corresponding_cve) in detected_vulns:
        print(f"{dep_url} at commit {commit_hash} is vulnerable to {corresponding_cve}")


if __name__=="__main__":
    main()