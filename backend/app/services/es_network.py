from elasticsearch import Elasticsearch

es = Elasticsearch("http://localhost:9200")

INDEX_NAME = "live-network"

def store_connection(connection):

    es.index(
        index=INDEX_NAME,
        document=connection
    )

def refresh_connections():
    response = es.indices.refresh(index=INDEX_NAME)
    return response["_shards"]["failed"] == 0
